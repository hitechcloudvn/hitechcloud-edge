# Chia lưu lượng, phát hành canary và nhân bản request

> English: [../en/traffic.md](../en/traffic.md)

Từ 1.6.0 hitechcloud-edge có thể chia lưu lượng giữa các nhóm upstream theo phần trăm (`split_clients`), đưa client
được chọn sang canary theo header hoặc cookie, và gửi bản sao request tới một dịch vụ bóng (`mirror`). Sức khoẻ peer
trong một nhóm xem ở [Cấu hình → Upstream](configuration.md) (`outlier_detection`, `circuit_breaker`).

## split_clients

```
http {
    split_clients "${remote_addr}${http_user_agent}" $variant {
        10%   canary;
        5.5%  beta;
        *     stable;
    }
}
```

`split_clients <khoá> $<biến> { <phần trăm>% <giá trị>; … * <giá trị>; }` (mức http). Khoá (chuỗi có biến) được băm
bằng **MurmurHash2** — đúng hàm băm 32 bit của máy chủ cổ điển, nên cấu hình chuyển sang đây giữ nguyên mỗi client ở
cùng nhóm. Phần trăm là các lát cộng dồn của không gian băm, theo thứ tự, tối đa hai chữ số thập phân; `*` lấy phần
còn lại. Không có `*` thì client ngoài mọi lát nhận giá trị rỗng. Tổng không được vượt 100% (lỗi cấu hình).

- Giá trị được tính một lần mỗi request, khi biến được dùng lần đầu, và có thể chứa biến.
- Cùng khoá luôn vào cùng nhóm: dùng khoá ổn định (địa chỉ client, cookie mã người dùng, tham số).
- Biến dùng được ở mọi nơi nhận biến: `proxy_pass`, `map`, `add_header`, `return`, log…

## Phát hành canary

Chọn nhóm theo từng request bằng biến trong `proxy_pass`. `proxy_pass http://$var` có giá trị là tên một khối
`upstream` sẽ dùng nhóm đó (đủ cân bằng tải, health check…); giá trị khác được phân giải như tên host.

```
upstream stable { server 192.0.2.10:8080; server 192.0.2.11:8080; }
upstream canary { server 192.0.2.20:8080; }

# 5% người dùng theo cookie mã người dùng (không có thì theo địa chỉ client)
split_clients "${cookie_uid}${remote_addr}" $by_percent { 5% canary; * stable; }

# người kiểm thử tự chọn bằng header hoặc cookie
map $http_x_canary $by_header { default ""; 1 canary; }
map $cookie_canary $by_cookie { default $by_header; 1 canary; always canary; never stable; }

map $by_cookie $pool { "" $by_percent; default $by_cookie; }

server {
    location / {
        proxy_pass http://$pool;
        add_header X-Variant $pool always;
    }
}
```

Muốn tăng dần bản phát hành, nâng phần trăm canary rồi reload; client đã ở canary vẫn ở đó vì các lát mở rộng từ
đầu không gian băm. Nên kèm `outlier_detection` cho nhóm canary để peer canary hỏng bị loại nhanh, và so sánh metric
`hitechcloud_edge_upstream_peer_*` của hai nhóm.

## Nhân bản request (`mirror`)

```
location /api/ {
    mirror /shadow;
    mirror_request_body on;
    proxy_pass http://app;
}

location = /shadow {
    internal;
    proxy_pass http://app_next$request_uri;
    proxy_connect_timeout 1s;
    proxy_read_timeout 5s;
}
```

`mirror <uri> | off;` (http, server, location) gửi bản sao của mỗi request chính tới location `<uri>`, thường là một
location `internal` có `proxy_pass` tới nhóm bóng. Nhiều dòng `mirror` gửi nhiều bản sao; `mirror off` huỷ mirror kế
thừa từ mức ngoài. `mirror_request_body on | off;` (mặc định `on`) quyết định bản sao có kèm body hay không.

- Bản sao được gửi **chạy nền**, phản hồi của nó được đọc rồi bỏ; client không bao giờ chờ nó và không thấy lỗi của nó.
- Chỉ một lần thử tới một peer của nhóm bóng (không thử lại, không xếp hàng), giới hạn bởi `proxy_connect_timeout` +
  `proxy_read_timeout` của location bóng. Tối đa 512 bản sao đang chạy cùng lúc; vượt nữa thì bản sao bị bỏ.
- Với `mirror_request_body on`, request có body được đọc hết trước khi chuyển tiếp (giống module cổ điển), rồi phát
  lại từ bộ nhớ cho cả upstream chính lẫn bản sao. Bản sao của body lớn hơn 8 MiB bị bỏ qua (request chính không bị
  ảnh hưởng). Tắt body cho các endpoint tải lên dung lượng lớn.
- Bản sao dựng từ request chính: cùng method, header và tham số; location bóng quyết định URI (`$request_uri` giữ
  URI gốc). Header đặt bằng `proxy_set_header` trong location bóng được áp dụng.
- Nhân bản chạy một lần cho mỗi request chính (chuyển hướng nội bộ và `error_page` không sao chép lại), trước
  `try_files` và bộ xử lý nội dung, sau các kiểm tra truy cập (`allow`/`deny`, `auth_request`, giới hạn tốc độ).
- Nếu location bóng tự trả lời (`return`) hoặc không có `proxy_pass` thì không gửi gì.

Metric: `hitechcloud_edge_mirror_requests_total{result}` với `ok` (bên bóng đã trả lời, mã bất kỳ), `error`,
`timeout`, `dropped` (hết chỗ, hoặc `circuit_breaker` của nhóm bóng đang mở) và `skipped`.

Request nhân bản làm thay đổi trạng thái phía bóng (thao tác ghi bị lặp lại): chỉ trỏ mirror tới dịch vụ được dựng
cho việc đó.
