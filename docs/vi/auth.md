# Xác thực: auth_request, forward_auth, JWT, OpenID Connect

> English: [../en/auth.md](../en/auth.md)

Ngoài `allow`/`deny` và `auth_basic` ([Tham chiếu directive](directives.md#kiểm-soát-truy-cập)), 1.5.0 có thể giao
quyết định truy cập cho một sub-request (`auth_request`), cho dịch vụ xác thực bên ngoài (`forward_auth`) hoặc tự
kiểm tra JSON Web Token (`auth_jwt`); 1.7.0 thêm đăng nhập OpenID Connect (`auth_oidc`) và dịch vụ phân quyền
tương thích Envoy (`ext_authz`, xem [Dịch vụ ngoài](external-services.md)). Thứ tự kiểm tra: `allow`/`deny`, `auth_basic`, `auth_request`, rồi tới các
module (`forward_auth`, `auth_jwt`, `cors`…). Bước đầu tiên từ chối sẽ trả lời.

## auth_request

```
location = /_auth {
    internal;
    proxy_pass http://auth-service.example.com/verify;
    proxy_set_header X-Original-URI $request_uri;
}

location /app/ {
    auth_request /_auth;
    auth_request_set $user $upstream_http_x_user;
    proxy_set_header X-User $user;
    proxy_pass http://app;
}
```

| Directive | Ngữ cảnh | Ý nghĩa |
|---|---|---|
| `auth_request <uri> \| off;` | http, server, loc | Trước khi xử lý request, một sub-request tới `<uri>` (location cùng server, thường là `internal`) quyết định. |
| `auth_request_set $<var> <value>;` | http, server, loc | Sau sub-request được phép, gán biến từ kết quả: `$upstream_http_<name>` là header response của sub-request, `$upstream_status` là mã trạng thái. |

Sub-request dùng phương thức `GET`, các header của client và không có body (`Content-Length: 0`). Location của nó
có thể `proxy_pass` tới upstream (thử một peer, với timeout kết nối và đọc của location) hoặc tự trả lời
(`return`). Body response bị bỏ. Kết quả:

- **2xx**: request tiếp tục;
- **401**: client nhận 401, kèm header `WWW-Authenticate` của response sub-request;
- **403**: client nhận 403;
- mọi trường hợp khác (kể cả upstream không kết nối được): 500.

`error_page 401 = /login;` có thể biến lần từ chối thành trang đăng nhập. Bộ đếm:
`hitechcloud_edge_auth_requests_total{result="allowed|denied|error"}`.

## forward_auth (module `http.auth.forward`)

Cùng ý tưởng mà nhiều ingress controller dùng: một dịch vụ bên ngoài trả lời cho mọi request, và **lần từ chối của
nó được gửi nguyên cho client** — chuyển hướng tới trang đăng nhập hoạt động mà không cần `error_page`.

```
location / {
    forward_auth https://auth.example.com/verify copy_headers=X-User,X-Email cache=30s;
    proxy_pass http://app;
}
```

`forward_auth <url> [copy_headers=<Name>,…] [cache=<time>] [cache_key=<template>] [timeout=<time>] | off;`
(http, server, location).

- Request tới dịch vụ là `GET <url>` với các header của client (trừ header hop-by-hop, header khung truyền và mọi
  `X-Forwarded-*` client tự gửi) cộng `X-Forwarded-Method`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
  `X-Forwarded-Uri` và `X-Forwarded-For`. `timeout` mặc định 5 s.
- **2xx**: được phép. Các header nêu trong `copy_headers` được chép từ câu trả lời của dịch vụ vào request
  (upstream, FastCGI, `$http_…`); header có trong danh sách mà câu trả lời không có sẽ bị **xoá** khỏi request, nên
  client không giả mạo được.
- **Mã khác**: gửi cho client kèm body và các header `Location`, `WWW-Authenticate`, `Set-Cookie`, `Content-Type`,
  `Cache-Control`, `Retry-After`.
- Không kết nối được dịch vụ: 502; quá thời gian: 504.
- `cache=<time>` giữ các câu trả lời **cho phép** (cùng header đã chép) theo `cache_key` — mặc định gồm phương thức,
  host, URI, `Authorization` và `Cookie`. Lần từ chối không bao giờ được cache. Tối đa 10 000 mục.

## JWT (module `http.auth.jwt`)

```
location /api/ {
    auth_jwt api;
    auth_jwt_key_url https://idp.example.com/.well-known/jwks.json;
    auth_jwt_issuer https://idp.example.com/;
    auth_jwt_audience api.example.com;
    auth_jwt_claim_header X-User-Id sub;
    auth_jwt_claim_set $tenant org tenant;
    proxy_pass http://api;
}
```

| Directive | Ý nghĩa |
|---|---|
| `auth_jwt <realm> [token=<template>] \| off;` | Yêu cầu token hợp lệ. Mặc định lấy từ `Authorization: Bearer …`; `token=$cookie_session` (template bất kỳ) đọc ở chỗ khác. |
| `auth_jwt_key_file <file>;` | Khoá: JWKS (`{"keys": […]}`), một JWK, hoặc khoá công khai / chứng chỉ PEM. Lặp lại được. Đọc khi nạp cấu hình. |
| `auth_jwt_key_url <url> [refresh=<time>];` | Endpoint JWKS (`jwks_uri`). Tải ở request đầu tiên, sau đó mỗi `refresh` (mặc định `1h`), và cả khi token nêu `kid` chưa biết (xoay khoá; tối đa một lần mỗi 30 s, hoặc mỗi `refresh` nếu ngắn hơn). Lần làm mới lỗi giữ bộ khoá tốt gần nhất. |
| `auth_jwt_algorithms <alg>…;` | Thuật toán chấp nhận. Mặc định: HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512 (P-256, P-384, P-521), EdDSA (Ed25519). `none` không bao giờ được chấp nhận. |
| `auth_jwt_issuer <iss>…;` | `iss` phải là một trong các giá trị này. |
| `auth_jwt_audience <aud>…;` | `aud` (chuỗi hoặc mảng) phải chứa một trong các giá trị này. |
| `auth_jwt_leeway <time>;` | Độ lệch đồng hồ cho phép với `exp` và `nbf` (mặc định `0`). |
| `auth_jwt_claim_set $<var> <claim> [<nested>…];` | Đưa claim vào biến (đối tượng lồng nhau theo các tên liên tiếp; mảng nối bằng dấu phẩy). |
| `auth_jwt_claim_header <Header> <claim> [<nested>…];` | Đưa claim vào header request gửi upstream; bị xoá khi claim không có. |
| `auth_jwt_decrypt_key_file <file>;` | Từ 1.7.0. Khoá giải mã (JWKS / JWK có khoá riêng hoặc `oct`, khoá riêng PEM): token năm đoạn là JWT mã hoá (JWE: `dir`, `A128KW`, `A256KW`, `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW`; `A128GCM`, `A256GCM`, `A128CBC-HS256`, `A256CBC-HS512`), được giải mã trước, rồi JWT có chữ ký lồng bên trong được kiểm tra như thường. Token `RSA1_5` và token nén (`zip`) bị từ chối. Không có directive này thì token mã hoá bị từ chối. |
| `auth_jwt_allow_unsigned_jwe on \| off;` | Từ 1.7.0, mặc định `off`. Chấp nhận JWE mà nội dung là chính tập claim, không có chữ ký lồng. Để tắt khi mã hoá bằng khoá công khai: ai có khoá công khai cũng tạo được token như vậy. |

Mọi directive dùng được trong `http`, `server` và `location`. Kiểm tra: dạng JWS compact, tối đa 16 KiB, thuật
toán được phép và khớp kiểu khoá (khoá HMAC không bao giờ xác minh token RSA và ngược lại), `kid` chọn khoá khi có,
không có `crit` lạ, `exp` và `nbf` cùng độ lệch cho phép, rồi tới issuer và audience.

Biến: `$jwt_claim_<name>` cho mọi claim cấp ngoài cùng (giá trị đơn dạng chữ, mảng nối bằng dấu phẩy),
`$jwt_header_alg`, `$jwt_header_kid`, `$jwt_header_typ`. Thiếu token thì trả `401` với
`WWW-Authenticate: Bearer realm="<realm>"`; token không hợp lệ thêm `error="invalid_token"`. Bộ đếm:
`hitechcloud_edge_jwt_total{result="valid|missing|invalid"}`, `hitechcloud_edge_jwks_fetches_total{result}`.

**Lưu ý.** Kiểm tra JWT xác thực token, không đăng nhập người dùng. Hãy dùng token ngắn hạn; thu hồi trước `exp`
cần hỏi lại bên phát hành (`forward_auth`).

## OpenID Connect (module `http.auth.oidc`)

Từ 1.7.0. Edge là **relying party** OpenID Connect: location có `auth_oidc` yêu cầu đăng nhập ở một nhà cung cấp
OpenID (bất kỳ nhà cung cấp nào có discovery: Keycloak, Dex, Authentik, Entra ID, Google, IAM nội bộ…). Ứng dụng
phía sau chỉ cần đọc header request. Tắt cho tới khi có `auth_oidc`.

```
http {
    oidc_provider iam issuer=https://id.example.com/realms/main client_id=edge-portal
                  client_secret_file=/etc/hitechcloud-edge/oidc/portal.secret
                  scopes="openid email profile" session_ttl=8h post_logout_redirect=/;
    oidc_cookie_key_file /etc/hitechcloud-edge/oidc/cookie.key;   # 32 byte, dạng thô hoặc base64

    server {
        listen 443 ssl;
        server_name portal.example.com;
        …
        location / {
            auth_oidc iam;
            auth_oidc_claim_header X-User-Id sub;
            auth_oidc_claim_header X-User-Email email;
            proxy_pass http://127.0.0.1:3000;
        }
        location /admin/ {
            auth_oidc iam;
            auth_oidc_require groups admins ops;     # thuộc một trong các nhóm này
            proxy_pass http://127.0.0.1:3000;
        }
        location /health { auth_oidc off; return 200 "ok\n"; }
    }
}
```

| Directive | Ý nghĩa |
|---|---|
| `oidc_provider <name> issuer=<url> client_id=<id> client_secret_file=<file> [scopes="openid …"] [redirect_path=<path\|url>] [logout_path=<path>] [post_logout_redirect=<path\|url>] [session_ttl=8h] [cookie=<name>] [token_auth=client_secret_basic\|client_secret_post] [extra_auth_params=<a=b&c=d>] [discovery=<url>] [leeway=60s];` | Một nhà cung cấp (cấp http, lặp được với tên khác nhau). `issuer` phải là `https://` (`http://` chỉ cho host loopback) và trùng `issuer` của tài liệu discovery (mặc định `<issuer>/.well-known/openid-configuration`). `scopes` phải có `openid`. `redirect_path` mặc định `/.well-known/hitechcloud-edge/oidc/callback`, `logout_path` mặc định `/.well-known/hitechcloud-edge/oidc/logout`; đăng ký `https://<host><redirect_path>` ở nhà cung cấp. `cookie` mặc định `edge_oidc_<name>`. |
| `oidc_cookie_key_file <file>;` | Khoá của các cookie được mã hoá (cấp http). Không có thì mỗi process tự sinh khoá ngẫu nhiên (cảnh báo): phiên mất khi khởi động lại hoặc reload và không dùng chung giữa các process hay máy. |
| `auth_oidc <provider> \| off;` | Yêu cầu có phiên (http, server, location; kế thừa). |
| `auth_oidc_claim_header <Header> <claim>;` | Đặt header request từ một claim của phiên; header do client gửi luôn bị thay hoặc xoá nên không giả mạo được. Lặp được. |
| `auth_oidc_require <claim> <value>…;` | Claim (chuỗi, hoặc mảng chuỗi như `groups`) phải bằng / chứa một trong các giá trị, ngược lại 403. Nhiều directive thì phải thoả tất cả. |

**Luồng.** Trình duyệt điều hướng (GET/HEAD nhận `text/html`) mà không có phiên hợp lệ nhận `302` tới
`authorization_endpoint` của nhà cung cấp (authorization code flow, PKCE `S256`, `state` và `nonce` ngẫu nhiên);
giao dịch (state, nonce, verifier, đường dẫn quay lại) nằm trong một cookie mã hoá ngắn hạn (10 phút). Request khác
(gọi API, `fetch`) nhận `401`. Tại redirect path edge kiểm tra `state` (so sánh thời gian hằng), đổi code ở
`token_endpoint` (client secret qua HTTP Basic hoặc trong form), kiểm tra ID token (chữ ký theo JWKS của nhà cung cấp
— xoay khoá qua bộ đệm khoá của module JWT — hoặc theo client secret với HS256/384/512; `iss`, `aud` chứa client id,
`azp` nếu có, `exp`, `iat`, `nonce`, với `leeway`), lưu phiên rồi đưa trình duyệt về đường dẫn ban đầu. Đường dẫn
quay lại luôn là đường dẫn nội bộ: đích tuyệt đối hoặc `//host` thành `/`.

**Phiên.** Một cookie (`HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` khi qua https hoặc khi `redirect_path` là URL
https) chứa JWE (`dir` + `A256GCM`) của các claim `sub`, `email`, `email_verified`, `name`, `preferred_username`,
`groups`, `roles` và các claim được nêu trong directive ở trên (chuỗi cắt còn 256 byte, mảng tối đa 64 phần tử, tổng
dưới 4 KiB), nhà cung cấp và thời điểm hết hạn (`session_ttl`). Cookie phiên bị bỏ khỏi header `Cookie` gửi upstream.
Claim cũng là biến `$oidc_claim_<name>` (mảng nối bằng dấu phẩy). Phiên không được gia hạn: sau `session_ttl` lần
điều hướng kế tiếp đăng nhập lại (thường im lặng khi phiên của nhà cung cấp còn).

**Đăng xuất.** Logout path xoá cookie và chuyển tới `end_session_endpoint` của nhà cung cấp (kèm `client_id` và
`post_logout_redirect_uri`) nếu tài liệu discovery có, ngược lại tới `post_logout_redirect` (mặc định `/`).

**Lưu ý bảo mật.** Dùng https: không có TLS thì cookie không `Secure` (cảnh báo khi nạp cấu hình với listener
không phải loopback). Giữ `oidc_cookie_key_file` và client secret quyền `0600` và giống nhau trên mọi node cần nhận
cùng phiên; đổi khoá sẽ đăng xuất mọi người. Edge không lưu phiên phía máy chủ nên không thu hồi được phiên trước
`session_ttl` ngoài cách đổi khoá — đặt `session_ttl` ngắn ở nơi quan trọng. Logout path là GET (trang khác site có
thể làm người dùng đăng xuất, không thể đăng nhập hộ).

Bộ đếm: `hitechcloud_edge_oidc_logins_started_total`, `hitechcloud_edge_oidc_logins_succeeded_total`,
`hitechcloud_edge_oidc_logins_failed_total{reason="state|provider_error|token_endpoint|id_token|nonce|discovery"}`,
`hitechcloud_edge_oidc_sessions_total{result="valid|missing|invalid|expired|forbidden"}`,
`hitechcloud_edge_oidc_logouts_total`, `hitechcloud_edge_oidc_fetch_errors_total{kind="discovery|jwks"}`.
