# Nén, file nén sẵn và liệt kê thư mục

> English: [../en/compression.md](../en/compression.md)

Từ 1.5.0, hitechcloud-edge nén response bằng **gzip**, **brotli** hoặc **zstd**, chọn theo `Accept-Encoding` của
client, phục vụ **file nén sẵn** (`.br`, `.zst`, `.gz` cạnh file gốc) và có thể liệt kê thư mục (**autoindex**,
HTML hoặc JSON). Trang này cũng nói về request range có điều kiện cho file tĩnh (`If-Range`, `If-Match`).

## Nén động

```
http {
    gzip on;     gzip_types text/css application/javascript application/json image/svg+xml;
    brotli on;   brotli_types text/css application/javascript application/json image/svg+xml;
    zstd on;     zstd_types text/css application/javascript application/json image/svg+xml;
    gzip_min_length 256;
}
```

Mỗi kiểu nén có cùng bộ directive (dùng được trong `http`, `server`, `location`; `gzip`, `brotli` và `zstd` dùng
được cả trong `if`):

| Directive | Mặc định | Ý nghĩa |
|---|---|---|
| `gzip`, `brotli`, `zstd on \| off;` | `off` | Bật kiểu nén. |
| `gzip_types`, `brotli_types`, `zstd_types <mime>… \| *;` | `text/html` | Các kiểu được nén; `text/html` luôn có. Với `*`, các kiểu vốn đã nén (ảnh trừ SVG/ICO/BMP, audio, video, font WOFF, file nén) vẫn bị bỏ qua. |
| `gzip_comp_level <1-9>;`, `brotli_comp_level <0-11>;`, `zstd_comp_level <1-19>;` | `1`, `6`, `3` | Mức nén (cho phép biến; giá trị ngoài khoảng bị kẹp lại). |
| `gzip_min_length`, `brotli_min_length`, `zstd_min_length <bytes>;` | `20` | Response có `Content-Length` nhỏ hơn không được nén. |
| `gzip_proxied off \| any …;` | `off` | Request có `Via` (đi qua proxy khác) chỉ được nén khi có `any`; áp dụng cho mọi kiểu nén. |
| `gzip_vary on \| off;` | `off` | Thêm `Vary: Accept-Encoding`. Khi bật `brotli` hoặc `zstd` thì header luôn được thêm. |

`brotli_window`, `brotli_buffers` và `zstd_buffers` được chấp nhận, không có tác dụng.

**Thương lượng.** `Accept-Encoding` của client được phân tích cùng q-value (RFC 9110 §12.5.3): kiểu có `q=0` bị
từ chối, `x-gzip` tính là `gzip`, `*` đại diện cho mọi kiểu không được liệt kê. Trong các kiểu đã bật, kiểu có
q-value cao nhất thắng; bằng nhau thì theo thứ tự **br, zstd, gzip**. `identity` (hoặc không có kiểu nào chấp nhận
được) giữ nguyên response. Biến `$edge_accept_encoding` cho kiểu nén tốt nhất mà client chấp nhận (`br`, `zstd`,
`gzip` hoặc rỗng), dù có bật nén hay không — hữu ích khi đưa vào khoá cache.

**Khi nào response được nén.** Mã 200, 403 hoặc 404; không phải request `HEAD`; HTTP/1.1 trở lên; kiểu nằm trong
danh sách; độ dài (khi biết) đạt mức tối thiểu; response chưa có `Content-Encoding` (upstream đã nén thì không bao
giờ nén lại) và không có `Cache-Control: no-transform`. Response sau khi nén bỏ `Content-Length` (chunked hoặc
khung HTTP/2) và `Accept-Ranges`, `ETag` mạnh chuyển thành yếu (`W/"…"`). Mọi response có thể được nén đều mang
`Vary: Accept-Encoding` (khi `gzip_vary on` hoặc bật kiểu nén khác), kể cả khi client này nhận bản không nén, để
cache dùng chung tách riêng các biến thể.

Biến thể đã nén của file tĩnh được giữ trong cache bộ nhớ 64 MiB (biến thể tối đa 2 MiB, theo file, kiểu nén và
mức nén) nên mỗi file chỉ nén một lần cho mỗi lần sửa đổi. Bộ đếm:
`hitechcloud_edge_compressed_responses_total{coding}` và `hitechcloud_edge_gzip_variant_total{result}`.

## Micro-cache và kiểu nén

Response đã cache giữ nguyên `Content-Encoding` lúc được lưu. Cache chỉ trả một mục có kiểu nén mà client chấp
nhận; nếu không, request đi tới upstream như một lần miss. Để giữ một mục cho mỗi kiểu nén, đưa kiểu đã thương
lượng vào khoá:

```
proxy_cache_key "$scheme$host$request_uri$edge_accept_encoding";
```

## File nén sẵn

Công cụ build có thể ghi `app.js.br`, `app.js.zst` và `app.js.gz` cạnh `app.js`. Với

```
location /assets/ {
    precompressed br zstd gzip;
}
```

request tới `/assets/app.js` được trả bằng file tốt nhất mà client chấp nhận (theo q-value, rồi theo thứ tự trong
directive) và có tồn tại. Response mang `Content-Type` của file gốc, `Content-Encoding` và `Vary: Accept-Encoding`,
không có `Accept-Ranges`; file gốc được dùng cho request `Range` và cho client không chấp nhận kiểu nào trong danh
sách. `precompressed off;` tắt cấu hình thừa kế; `zst` là tên khác của `zstd`.

Các dạng cổ điển tương đương: `gzip_static on;`, `brotli_static on;`, `zstd_static on;` (`always` hoạt động như
`on`). Nén động không bao giờ nén lại một response đã nén sẵn.

## Liệt kê thư mục (autoindex)

```
location /downloads/ {
    autoindex on;
    autoindex_format html;      # hoặc json
    autoindex_exact_size off;   # 1.2K, 3.4M thay vì số byte
    autoindex_localtime on;     # giờ địa phương thay vì UTC
}
```

Request tới thư mục không có file `index` được trả bằng danh sách: thư mục trước, rồi tới file, sắp theo tên; tên
bắt đầu bằng `.` bị ẩn; tối đa 10 000 mục. Tên được escape HTML và mã hoá phần trăm trong liên kết, nên tên file
không thể chèn mã HTML. Định dạng JSON là một mảng
`{"name", "type": "directory"|"file", "mtime" (ngày kiểu RFC 7231), "size" (chỉ với file)}`. Chỉ trả lời `GET` và
`HEAD` (các phương thức khác: 405).

## Request có điều kiện và range trên file tĩnh

File tĩnh mang `ETag` và `Last-Modified` và trả lời:

- `If-None-Match` (so sánh yếu) và `If-Modified-Since` bằng 304;
- `If-Match` và `If-Unmodified-Since` không khớp bằng **412**;
- `Range` kèm `If-Range`: trả range (206) khi giá trị `If-Range` là `ETag` mạnh hiện tại hoặc đúng ngày
  `Last-Modified`, nếu không thì trả cả file (200) — client tải tiếp không bao giờ trộn hai phiên bản.
