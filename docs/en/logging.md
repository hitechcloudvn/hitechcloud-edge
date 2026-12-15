# Logging

> Tiếng Việt: [../vi/logging.md](../vi/logging.md)

hitechcloud-edge writes two kinds of logs:

| Log | Content | Where |
|---|---|---|
| **Access log** | one line per request, format chosen with `log_format` | files given by `access_log` (default `/var/log/hitechcloud-edge/access.log`) |
| **Daemon / error log** | start-up, warnings, upstream errors, limit rejections, WAF and rule errors | `/var/log/hitechcloud-edge/daemon.log` when running with `-d` (path: `--error-log`), otherwise standard error (journald under systemd without `-d`) |

ModSecurity's audit log is a third, separate file configured by `SecAuditLog` (see [WAF](waf.md#modsecurity)).

## Access log

```
http {
    log_format main '$remote_addr - $remote_user [$time_local] "$edge_request_masked" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" $request_time $upstream_response_time "$upstream_cache_status"';

    log_format json escape=json '{"time":"$time_iso8601","ip":"$remote_addr","host":"$host",'
                                '"req":"$edge_request_masked","status":$status,"rt":$request_time}';

    access_log /var/log/hitechcloud-edge/access.log main;

    map $status $loggable { ~^[23] 0; default 1; }

    server {
        server_name example.com;
        access_log /var/log/hitechcloud-edge/vhosts/example.com.log main;
        access_log /var/log/hitechcloud-edge/vhosts/example.com-errors.log json if=$loggable;
        location = /healthz { access_log off; return 200; }
    }
}
```

- `log_format <name> [escape=default|json|none] <string>…` (http level). The strings are concatenated. A format named
  `combined` is predefined:
  `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`.
- Escaping: `default` writes `"`, `\` and bytes outside printable ASCII as `\xHH`, and empty values as `-`;
  `json` escapes for JSON strings and writes empty values as nothing; `none` writes values unchanged.
- `access_log <path> [format] [if=<condition>]` may appear several times; the innermost level that has
  `access_log` wins (`off` disables). The path may contain variables. With `if=`, the line is written only when the
  condition is non-empty and not `0`.
- Lines are written by a background thread: batched, flushed every second. Parameters `buffer=`, `flush=` and
  `gzip` are accepted and ignored.
- **Log rotation needs no signal**: when a log file is moved or deleted (its inode changes), the next line opens a
  new file. A standard `logrotate` rule with `create` (and optionally `delaycompress`) is enough, without a
  `postrotate` command.

### Time zone in the access log

`$time_local` (`15/Dec/2026:13:05:42 +0700`) and `$time_iso8601` (`2026-12-15T13:05:42+07:00`) use the host's time
zone (`TZ` or `/etc/localtime`).

### Masking

`$edge_request_masked` is `$request` with the **values** of sensitive query parameters replaced by `***`. The names
are compared without case (and with a trailing `[]` removed): `code`, `token`, `access_token`, `id_token`,
`refresh_token`, `sig`, `signature`, `otp`, `password`, `pass`, `passwd`, `secret`, `key`, `api_key`, `apikey`,
`email`, `phone`, `cccd`, `session`, `sid`, `auth`, `ticket`, `hash`. Use it instead of `$request` to keep secrets
and personal data out of logs.

## Daemon / error log

Format:

```
[2026-12-15T12:01:28.855+07:00 WARN  pingora_proxy] upstream 192.0.2.10:8080 failed: …
```

- The level is set with `RUST_LOG` (default `warn`; the systemd unit sets `RUST_LOG=warn`). Examples:
  `RUST_LOG=info`, `RUST_LOG=warn,hitechcloud_edge=debug`.
- **Time zone**: the host's local time with an explicit offset and milliseconds (default), or UTC (`…Z`):

  ```
  log_timezone utc;          # main context, outside http
  ```

  or `serve --log-timezone utc` (the option wins over the directive). `-t` rejects values other than `local` and
  `utc`.
- Without `-d` the log goes to standard error, so under systemd it is in the journal
  (`journalctl -u hitechcloud-edge`); the packaged unit uses `-d`, so it is in `daemon.log`.
- **JSON** (since 1.4.0, for container log collectors): `--log-format json` or the environment variable
  `EDGE_LOG_FORMAT=json` writes one JSON object per line instead of the text format (the option wins; default
  `text`). The time stamp follows the same time zone rules:

  ```
  {"time":"2026-12-15T05:01:28.855Z","level":"WARN","target":"pingora_proxy","msg":"upstream 192.0.2.10:8080 failed: …"}
  ```

## Shipping logs elsewhere

The repository contains optional scripts in `deploy/logs/` used by the maintainers to ship logs to write-once
(object-lock) storage and to read them back. They are examples, not part of the packages.
