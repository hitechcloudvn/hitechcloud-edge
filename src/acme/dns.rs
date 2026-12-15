//! DNS providers of ACME DNS-01 (`acme_dns <provider> key=value…;`): cPanel (UAPI), Cloudflare (API v4), RFC 2136
//! dynamic updates (TSIG) and `exec` (an external program). Modules add providers through `edge_api::Module`.

use std::time::Duration;

use base64::Engine as _;
use edge_api::{async_trait, DnsProvider};

pub type Built = Result<Box<dyn DnsProvider>, String>;
/// DNS providers of the compiled-in modules, by name and parameters.
pub type ModuleProviders<'a> = &'a dyn Fn(&str, &[(String, String)]) -> Option<Built>;

/// Built-in provider `name`; `None` when it is not one.
pub fn builtin(name: &str, params: &[(String, String)]) -> Option<Built> {
    Some(match name {
        "cpanel" => Cpanel::new(params).map(|p| Box::new(p) as Box<dyn DnsProvider>),
        "cloudflare" => Cloudflare::new(params).map(|p| Box::new(p) as Box<dyn DnsProvider>),
        "rfc2136" => Rfc2136::new(params).map(|p| Box::new(p) as Box<dyn DnsProvider>),
        "exec" => Exec::new(params).map(|p| Box::new(p) as Box<dyn DnsProvider>),
        _ => return None,
    })
}

fn get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn only(params: &[(String, String)], provider: &str, allowed: &[&str]) -> Result<(), String> {
    match params.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
        Some((k, _)) => Err(format!("unknown parameter \"{k}\" of DNS provider \"{provider}\" (expected {})", allowed.join(", "))),
        None => Ok(()),
    }
}

fn propagation(params: &[(String, String)], default: u64) -> Result<Duration, String> {
    match get(params, "propagation") {
        Some(v) => crate::proxy::upstream::parse_time(v).ok_or_else(|| format!("invalid propagation \"{v}\"")),
        None => Ok(Duration::from_secs(default)),
    }
}

/// Parent domains of a record name, longest first (`_acme-challenge.a.example.com` → `a.example.com`,
/// `example.com`).
pub fn zones_of(record: &str) -> Vec<String> {
    let labels: Vec<&str> = record.trim_end_matches('.').split('.').collect();
    (1..labels.len().saturating_sub(1)).map(|i| labels[i..].join(".")).collect()
}

// --- HTTPS client -------------------------------------------------------------------------------------------------

type Client =
    hyper_util::client::legacy::Client<hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>, http_body_util::Full<bytes::Bytes>>;

fn client() -> Result<Client, String> {
    let https =
        hyper_rustls::HttpsConnectorBuilder::new().with_native_roots().map_err(|e| format!("system roots: {e}"))?.https_or_http().enable_http1().build();
    Ok(hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(https))
}

/// One JSON request; (status, body).
async fn json(c: &Client, method: &str, url: &str, headers: &[(&str, &str)], body: Option<serde_json::Value>) -> Result<(u16, serde_json::Value), String> {
    use http_body_util::BodyExt;
    let mut b = http::Request::builder().method(method).uri(url).header("accept", "application/json").header("user-agent", "hitechcloud-edge-acme");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let payload = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            bytes::Bytes::from(v.to_string())
        }
        None => bytes::Bytes::new(),
    };
    let req = b.body(http_body_util::Full::new(payload)).map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(Duration::from_secs(30), c.request(req))
        .await
        .map_err(|_| format!("{method} {url}: timed out"))?
        .map_err(|e| format!("{method} {url}: {e}"))?;
    let status = resp.status().as_u16();
    let raw = tokio::time::timeout(Duration::from_secs(30), resp.into_body().collect())
        .await
        .map_err(|_| "response timed out".to_string())?
        .map_err(|e| e.to_string())?
        .to_bytes();
    let v = serde_json::from_slice(&raw).unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&raw).chars().take(300).collect()));
    Ok((status, v))
}

fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

// --- cPanel (UAPI DNS::parse_zone / DNS::mass_edit_zone) ----------------------------------------------------------

pub struct Cpanel {
    url: String,
    auth: String,
    zone: Option<String>,
    ttl: u32,
    propagation: Duration,
    client: Client,
}

impl Cpanel {
    fn new(p: &[(String, String)]) -> Result<Cpanel, String> {
        only(p, "cpanel", &["url", "user", "token", "zone", "ttl", "propagation"])?;
        let url = get(p, "url").ok_or("cpanel: url= (https://host:2083) is required")?.trim_end_matches('/').to_string();
        let user = get(p, "user").ok_or("cpanel: user= is required")?;
        let token = get(p, "token").ok_or("cpanel: token= (API token) is required")?;
        let ttl = get(p, "ttl").map(|v| v.parse().map_err(|_| format!("invalid ttl \"{v}\""))).transpose()?.unwrap_or(60);
        Ok(Cpanel {
            url,
            auth: format!("cpanel {user}:{token}"),
            zone: get(p, "zone").map(str::to_string),
            ttl,
            propagation: propagation(p, 60)?,
            client: client()?,
        })
    }

    async fn uapi(&self, func: &str, query: &str) -> Result<serde_json::Value, String> {
        let url = format!("{}/execute/DNS/{func}?{query}", self.url);
        let (status, v) = json(&self.client, "GET", &url, &[("authorization", &self.auth)], None).await?;
        if status != 200 || v["status"].as_i64() != Some(1) {
            let errors = v["errors"].as_array().map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join("; ")).unwrap_or_default();
            return Err(format!("DNS::{func}: HTTP {status} {errors}"));
        }
        Ok(v)
    }

    /// Zone records and SOA serial.
    async fn zone(&self, zone: &str) -> Result<(Vec<serde_json::Value>, String), String> {
        let v = self.uapi("parse_zone", &format!("zone={}", enc(zone))).await?;
        let records = v["data"].as_array().cloned().unwrap_or_default();
        let b64 = |s: &serde_json::Value| {
            s.as_str().and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok()).map(|b| String::from_utf8_lossy(&b).into_owned())
        };
        let serial = records
            .iter()
            .find(|r| r["record_type"] == "SOA")
            .and_then(|r| r["data_b64"].get(2).and_then(b64))
            .ok_or_else(|| format!("no SOA serial in zone {zone}"))?;
        Ok((records, serial))
    }

    async fn find_zone(&self, record: &str) -> Result<String, String> {
        if let Some(z) = &self.zone {
            return Ok(z.clone());
        }
        for z in zones_of(record) {
            if self.zone(&z).await.is_ok() {
                return Ok(z);
            }
        }
        Err(format!("no cPanel zone for {record} (set zone=)"))
    }
}

#[async_trait]
impl DnsProvider for Cpanel {
    async fn present(&self, name: &str, value: &str) -> Result<String, String> {
        let zone = self.find_zone(name).await?;
        let (_, serial) = self.zone(&zone).await?;
        let add = serde_json::json!({"dname": format!("{name}."), "ttl": self.ttl, "record_type": "TXT", "data": [value]}).to_string();
        self.uapi("mass_edit_zone", &format!("zone={}&serial={}&add={}", enc(&zone), enc(&serial), enc(&add))).await?;
        Ok(zone)
    }

    async fn cleanup(&self, name: &str, value: &str, zone: &str) -> Result<(), String> {
        let (records, serial) = self.zone(zone).await?;
        let b64 = |s: &serde_json::Value| {
            s.as_str().and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok()).map(|b| String::from_utf8_lossy(&b).into_owned())
        };
        let rel = name.strip_suffix(&format!(".{zone}")).unwrap_or(name);
        let line = records.iter().find(|r| {
            r["record_type"] == "TXT"
                && b64(&r["dname_b64"]).is_some_and(|d| d == rel || d.trim_end_matches('.') == name)
                && r["data_b64"].as_array().is_some_and(|a| a.iter().filter_map(b64).any(|d| d == value))
        });
        let Some(line) = line.and_then(|r| r["line_index"].as_i64()) else { return Ok(()) };
        self.uapi("mass_edit_zone", &format!("zone={}&serial={}&remove={line}", enc(zone), enc(&serial))).await.map(|_| ())
    }

    fn propagation(&self) -> Duration {
        self.propagation
    }
}

// --- Cloudflare (API v4, API token with Zone.DNS:Edit) -------------------------------------------------------------

pub struct Cloudflare {
    endpoint: String,
    bearer: String,
    zone_id: Option<String>,
    propagation: Duration,
    client: Client,
}

impl Cloudflare {
    fn new(p: &[(String, String)]) -> Result<Cloudflare, String> {
        only(p, "cloudflare", &["api_token", "zone_id", "endpoint", "propagation"])?;
        let token = get(p, "api_token").ok_or("cloudflare: api_token= is required")?;
        Ok(Cloudflare {
            endpoint: get(p, "endpoint").unwrap_or("https://api.cloudflare.com/client/v4").trim_end_matches('/').to_string(),
            bearer: format!("Bearer {token}"),
            zone_id: get(p, "zone_id").map(str::to_string),
            propagation: propagation(p, 20)?,
            client: client()?,
        })
    }

    async fn call(&self, method: &str, path: &str, body: Option<serde_json::Value>) -> Result<serde_json::Value, String> {
        let (status, v) = json(&self.client, method, &format!("{}{path}", self.endpoint), &[("authorization", &self.bearer)], body).await?;
        if !(200..300).contains(&status) || v["success"] == false {
            return Err(format!("{method} {path}: HTTP {status} {}", v["errors"]));
        }
        Ok(v)
    }

    async fn zone(&self, record: &str) -> Result<String, String> {
        if let Some(z) = &self.zone_id {
            return Ok(z.clone());
        }
        for z in zones_of(record) {
            let v = self.call("GET", &format!("/zones?name={}", enc(&z)), None).await?;
            if let Some(id) = v["result"].get(0).and_then(|r| r["id"].as_str()) {
                return Ok(id.to_string());
            }
        }
        Err(format!("no Cloudflare zone for {record}"))
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    async fn present(&self, name: &str, value: &str) -> Result<String, String> {
        let zone = self.zone(name).await?;
        let v = self
            .call("POST", &format!("/zones/{zone}/dns_records"), Some(serde_json::json!({"type": "TXT", "name": name, "content": value, "ttl": 60})))
            .await?;
        let id = v["result"]["id"].as_str().ok_or("no record id in the answer")?;
        Ok(format!("{zone}/{id}"))
    }

    async fn cleanup(&self, _name: &str, _value: &str, id: &str) -> Result<(), String> {
        let (zone, rec) = id.split_once('/').ok_or("invalid record id")?;
        self.call("DELETE", &format!("/zones/{zone}/dns_records/{rec}"), None).await.map(|_| ())
    }

    fn propagation(&self) -> Duration {
        self.propagation
    }
}

// --- RFC 2136 dynamic update with TSIG (RFC 8945) ------------------------------------------------------------------

pub struct Rfc2136 {
    server: String,
    zone: String,
    key: Option<(String, &'static aws_lc_rs::hmac::Algorithm, &'static str, Vec<u8>)>,
    ttl: u32,
    propagation: Duration,
}

impl Rfc2136 {
    fn new(p: &[(String, String)]) -> Result<Rfc2136, String> {
        only(p, "rfc2136", &["server", "zone", "key_name", "key_secret", "key_algorithm", "ttl", "propagation"])?;
        let server = get(p, "server").ok_or("rfc2136: server= (address[:port]) is required")?;
        let server = match server.parse::<std::net::IpAddr>() {
            Ok(ip) => std::net::SocketAddr::new(ip, 53).to_string(),
            Err(_) if server.parse::<std::net::SocketAddr>().is_ok() || server.contains(':') => server.to_string(),
            Err(_) => format!("{server}:53"),
        };
        let zone = get(p, "zone").ok_or("rfc2136: zone= is required")?.trim_end_matches('.').to_ascii_lowercase();
        let key = match (get(p, "key_name"), get(p, "key_secret")) {
            (Some(n), Some(s)) => {
                let (alg, alg_name) = match get(p, "key_algorithm").unwrap_or("hmac-sha256") {
                    "hmac-sha256" => (&aws_lc_rs::hmac::HMAC_SHA256, "hmac-sha256"),
                    "hmac-sha512" => (&aws_lc_rs::hmac::HMAC_SHA512, "hmac-sha512"),
                    a => return Err(format!("rfc2136: unsupported key_algorithm \"{a}\" (hmac-sha256, hmac-sha512)")),
                };
                let secret = base64::engine::general_purpose::STANDARD.decode(s).map_err(|e| format!("rfc2136: key_secret: {e}"))?;
                Some((n.trim_end_matches('.').to_ascii_lowercase(), alg, alg_name, secret))
            }
            (None, None) => None,
            _ => return Err("rfc2136: key_name and key_secret go together".into()),
        };
        let ttl = get(p, "ttl").map(|v| v.parse().map_err(|_| format!("invalid ttl \"{v}\""))).transpose()?.unwrap_or(60);
        Ok(Rfc2136 { server, zone, key, ttl, propagation: propagation(p, 5)? })
    }

    /// UPDATE message adding (`add`) or deleting the TXT record.
    pub fn message(&self, id: u16, name: &str, value: &str, add: bool, time: u64) -> Result<Vec<u8>, String> {
        let mut m = Vec::with_capacity(256);
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&[0x28, 0x00]); // opcode UPDATE
        m.extend_from_slice(&[0, 1, 0, 0, 0, 1, 0, 0]); // ZOCOUNT 1, PRCOUNT 0, UPCOUNT 1, ADCOUNT 0
        put_name(&mut m, &self.zone)?;
        m.extend_from_slice(&[0, 6, 0, 1]); // SOA IN
        put_name(&mut m, name)?;
        m.extend_from_slice(&[0, 16]); // TXT
        let (class, ttl) = if add { (1u16, self.ttl) } else { (254u16, 0) }; // IN / NONE (delete this RR)
        m.extend_from_slice(&class.to_be_bytes());
        m.extend_from_slice(&ttl.to_be_bytes());
        let txt = value.as_bytes();
        if txt.len() > 255 {
            return Err("TXT value too long".into());
        }
        m.extend_from_slice(&((txt.len() + 1) as u16).to_be_bytes());
        m.push(txt.len() as u8);
        m.extend_from_slice(txt);
        if let Some((key, alg, alg_name, secret)) = &self.key {
            // MAC over the message + TSIG variables (RFC 8945 §4.3.3)
            let mut vars = Vec::new();
            put_name(&mut vars, key)?;
            vars.extend_from_slice(&[0, 255, 0, 0, 0, 0]); // class ANY, TTL 0
            put_name(&mut vars, alg_name)?;
            vars.extend_from_slice(&time.to_be_bytes()[2..]);
            vars.extend_from_slice(&300u16.to_be_bytes()); // fudge
            vars.extend_from_slice(&[0, 0, 0, 0]); // error, other len
            let k = aws_lc_rs::hmac::Key::new(**alg, secret);
            let mut ctx = aws_lc_rs::hmac::Context::with_key(&k);
            ctx.update(&m);
            ctx.update(&vars);
            let mac = ctx.sign();
            let mac = mac.as_ref();
            let mut rdata = Vec::new();
            put_name(&mut rdata, alg_name)?;
            rdata.extend_from_slice(&time.to_be_bytes()[2..]);
            rdata.extend_from_slice(&300u16.to_be_bytes());
            rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
            rdata.extend_from_slice(mac);
            rdata.extend_from_slice(&id.to_be_bytes());
            rdata.extend_from_slice(&[0, 0, 0, 0]);
            put_name(&mut m, key)?;
            m.extend_from_slice(&[0, 250, 0, 255, 0, 0, 0, 0]); // TSIG ANY TTL 0
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend_from_slice(&rdata);
            m[11] = 1; // ADCOUNT 1
        }
        Ok(m)
    }

    async fn send(&self, name: &str, value: &str, add: bool) -> Result<(), String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let id: u16 = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(1) & 0xffff) as u16;
        let msg = self.message(id, name, value, add, super::now() as u64)?;
        let io = async {
            let mut s = tokio::net::TcpStream::connect(&self.server).await?;
            s.write_all(&(msg.len() as u16).to_be_bytes()).await?;
            s.write_all(&msg).await?;
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await?;
            let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut resp).await?;
            Ok::<_, std::io::Error>(resp)
        };
        let resp = tokio::time::timeout(Duration::from_secs(15), io)
            .await
            .map_err(|_| format!("{}: timed out", self.server))?
            .map_err(|e| format!("{}: {e}", self.server))?;
        if resp.len() < 12 || resp[0..2] != id.to_be_bytes() {
            return Err(format!("{}: invalid answer", self.server));
        }
        match resp[3] & 0x0f {
            0 => Ok(()),
            r => Err(format!("{}: update refused ({})", self.server, rcode(r))),
        }
    }
}

fn rcode(r: u8) -> &'static str {
    match r {
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "error",
    }
}

fn put_name(m: &mut Vec<u8>, name: &str) -> Result<(), String> {
    for l in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        if l.len() > 63 {
            return Err(format!("label too long in {name}"));
        }
        m.push(l.len() as u8);
        m.extend(l.bytes().map(|b| b.to_ascii_lowercase()));
    }
    m.push(0);
    Ok(())
}

#[async_trait]
impl DnsProvider for Rfc2136 {
    async fn present(&self, name: &str, value: &str) -> Result<String, String> {
        self.send(name, value, true).await.map(|_| String::new())
    }

    async fn cleanup(&self, name: &str, value: &str, _id: &str) -> Result<(), String> {
        self.send(name, value, false).await
    }

    fn propagation(&self) -> Duration {
        self.propagation
    }
}

// --- exec: `<program> present|cleanup <record> <value>` -------------------------------------------------------------

pub struct Exec {
    program: String,
    propagation: Duration,
}

impl Exec {
    fn new(p: &[(String, String)]) -> Result<Exec, String> {
        only(p, "exec", &["program", "propagation"])?;
        let program = crate::util::conf_path(get(p, "program").ok_or("exec: program= is required")?);
        Ok(Exec { program, propagation: propagation(p, 0)? })
    }

    async fn run(&self, action: &str, name: &str, value: &str) -> Result<String, String> {
        let mut cmd = tokio::process::Command::new(&self.program);
        cmd.arg(action).arg(name).arg(value).stdin(std::process::Stdio::null()).kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(120), cmd.output())
            .await
            .map_err(|_| format!("{} {action}: timed out", self.program))?
            .map_err(|e| format!("{}: {e}", self.program))?;
        if !out.status.success() {
            return Err(format!(
                "{} {action}: {} {}",
                self.program,
                out.status,
                String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect::<String>()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

#[async_trait]
impl DnsProvider for Exec {
    async fn present(&self, name: &str, value: &str) -> Result<String, String> {
        self.run("present", name, value).await
    }

    async fn cleanup(&self, name: &str, value: &str, _id: &str) -> Result<(), String> {
        self.run("cleanup", name, value).await.map(|_| ())
    }

    fn propagation(&self) -> Duration {
        self.propagation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(kv: &[(&str, &str)]) -> Vec<(String, String)> {
        kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn provider_parameters() {
        assert!(builtin("nope", &[]).is_none());
        assert!(builtin("cpanel", &p(&[("url", "https://h:2083"), ("user", "u")])).unwrap().is_err());
        assert!(builtin("cpanel", &p(&[("url", "https://h:2083"), ("user", "u"), ("token", "t")])).unwrap().is_ok());
        assert!(builtin("cloudflare", &p(&[("api_token", "t"), ("bogus", "1")])).unwrap().is_err());
        assert!(builtin("rfc2136", &p(&[("server", "192.0.2.1"), ("zone", "example.com"), ("key_name", "k")])).unwrap().is_err());
        assert!(builtin("exec", &p(&[("program", "/bin/true"), ("propagation", "5s")])).unwrap().is_ok());
        assert_eq!(zones_of("_acme-challenge.a.example.com"), vec!["a.example.com", "example.com"]);
    }

    #[test]
    fn rfc2136_update_message() {
        let r = Rfc2136::new(&p(&[("server", "192.0.2.1"), ("zone", "example.com."), ("key_name", "edge."), ("key_secret", "c2VjcmV0")])).unwrap();
        assert_eq!(r.server, "192.0.2.1:53");
        let m = r.message(0x1234, "_acme-challenge.example.com", "abc", true, 1_700_000_000).unwrap();
        assert_eq!(&m[0..4], &[0x12, 0x34, 0x28, 0x00]);
        assert_eq!(&m[4..12], &[0, 1, 0, 0, 0, 1, 0, 1]);
        // zone section: example.com SOA IN
        assert_eq!(&m[12..25], b"\x07example\x03com\x00");
        assert_eq!(&m[25..29], &[0, 6, 0, 1]);
        // update: TXT IN ttl 60 rdata "\x03abc"
        let upd = 29 + "_acme-challenge.example.com".len() + 2;
        assert_eq!(&m[upd..upd + 14], &[0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3, b'a', b'b', b'c']);
        // TSIG: key name, type 250, class ANY, then algorithm name and a 32-byte SHA-256 MAC
        let t = upd + 14;
        assert_eq!(&m[t..t + 6], b"\x04edge\x00");
        assert_eq!(&m[t + 6..t + 10], &[0, 250, 0, 255]);
        let alg = t + 16;
        assert_eq!(&m[alg..alg + 13], b"\x0bhmac-sha256\x00");
        assert_eq!(&m[alg + 13 + 8..alg + 13 + 10], &[0, 32]);
        // delete: class NONE, TTL 0, no TSIG without a key
        let r = Rfc2136::new(&p(&[("server", "[2001:db8::1]:5353"), ("zone", "example.com")])).unwrap();
        assert_eq!(r.server, "[2001:db8::1]:5353");
        let m = r.message(1, "_acme-challenge.example.com", "abc", false, 0).unwrap();
        assert_eq!(m[11], 0);
        assert_eq!(&m[upd..upd + 8], &[0, 16, 0, 254, 0, 0, 0, 0]);
    }
}
