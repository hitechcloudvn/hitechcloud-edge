# Xác thực: auth_request, forward_auth, JWT

> English: [../en/auth.md](../en/auth.md)

Ngoài `allow`/`deny` và `auth_basic` ([Tham chiếu directive](directives.md#kiểm-soát-truy-cập)), 1.5.0 có thể giao
quyết định truy cập cho một sub-request (`auth_request`), cho dịch vụ xác thực bên ngoài (`forward_auth`) hoặc tự
kiểm tra JSON Web Token (`auth_jwt`). Thứ tự kiểm tra: `allow`/`deny`, `auth_basic`, `auth_request`, rồi tới các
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

Mọi directive dùng được trong `http`, `server` và `location`. Kiểm tra: dạng JWS compact, tối đa 16 KiB, thuật
toán được phép và khớp kiểu khoá (khoá HMAC không bao giờ xác minh token RSA và ngược lại), `kid` chọn khoá khi có,
không có `crit` lạ, `exp` và `nbf` cùng độ lệch cho phép, rồi tới issuer và audience.

Biến: `$jwt_claim_<name>` cho mọi claim cấp ngoài cùng (giá trị đơn dạng chữ, mảng nối bằng dấu phẩy),
`$jwt_header_alg`, `$jwt_header_kid`, `$jwt_header_typ`. Thiếu token thì trả `401` với
`WWW-Authenticate: Bearer realm="<realm>"`; token không hợp lệ thêm `error="invalid_token"`. Bộ đếm:
`hitechcloud_edge_jwt_total{result="valid|missing|invalid"}`, `hitechcloud_edge_jwks_fetches_total{result}`.

**Lưu ý.** Kiểm tra JWT xác thực token, không đăng nhập người dùng. Hãy dùng token ngắn hạn; thu hồi trước `exp`
cần hỏi lại bên phát hành (`forward_auth`).
