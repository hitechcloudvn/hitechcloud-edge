# Kubernetes

> English: [../en/kubernetes.md](../en/kubernetes.md)

hitechcloud-edge chạy trong Kubernetes như một workload bình thường: container không chạy bằng root đứng sau một
Service, cấu hình nằm trong ConfigMap, chứng chỉ trong Secret. Entrypoint `hitechcloud-edge run` theo dõi các file đó
và nạp nóng (hot reload) mà không khởi động lại pod, dùng đúng cơ chế chuyển giao socket không gián đoạn như
`systemctl reload` trên máy chủ ([Vận hành](operations.md#tiến-trình-giám-sát-run)). Mọi nội dung ở đây có từ phiên bản
1.4.0.

Những gì có trong repository:

| Đường dẫn | Nội dung |
|---|---|
| `Dockerfile` | Image build từ mã nguồn (musl, tĩnh, không có ModSecurity) — cho CI và build cục bộ |
| `Dockerfile.release` | Image phát hành (bản glibc có ModSecurity), đăng lên `ghcr.io` |
| `packaging/container/` | File cấu hình đóng sẵn trong image |
| `charts/hitechcloud-edge/` | Helm chart |
| `deploy/kubernetes/base/`, `overlays/`, `examples/` | Kustomize base, overlay và bản demo |
| `deploy/kubernetes/validate.sh` | `helm lint`/`helm template` và `kustomize build`, kiểm tra bằng kubeconform |
| `deploy/kubernetes/e2e/run.sh` | Kiểm thử end-to-end trên kind (cũng chạy trong `.github/workflows/kubernetes.yml`) |

## Kiến trúc

```
                 Service (LoadBalancer / NodePort / ClusterIP)
                 80 -> 8080   443 -> 8443   (UDP 443 -> 8443 cho HTTP/3)
                                   |
   +-------------------------------v---------------------------------------------+
   | Pod                                                                           |
   |  container "edge"  (uid 65532, root file system chỉ đọc, không capability)   |
   |   PID 1: hitechcloud-edge run -c /etc/hitechcloud-edge/hitechcloud-edge.conf  |
   |     |-- giám sát tiến trình server; khi file đổi: kiểm tra, rồi chuyển socket |
   |     |   đang lắng nghe cho tiến trình server mới, tiến trình cũ xả kết nối    |
   |     |-- chuyển tiếp SIGTERM/SIGINT, thoát với mã thoát của server             |
   |     `-- server: cổng 8080/8443, admin 9180 (/metrics /healthz /readyz)       |
   |                                                                               |
   |  /etc/hitechcloud-edge/hitechcloud-edge.conf  (trong image: include conf/...) |
   |  /etc/hitechcloud-edge/conf/       <- ConfigMap                               |
   |  /etc/hitechcloud-edge/tls/NAME/   <- Secret kubernetes.io/tls (tls.crt/.key) |
   |  /etc/hitechcloud-edge/generated/  <- emptyDir (sidecar ingress controller)   |
   |  /tmp                              <- emptyDir (pid file, upgrade socket)     |
   +-------------------------------------------------------------------------------+
```

File vào của image `/etc/hitechcloud-edge/hitechcloud-edge.conf` chỉ có
`include /etc/hitechcloud-edge/conf/hitechcloud-edge.conf;`. Vì `run` theo dõi đệ quy thư mục chứa file truyền qua
`-c`, mọi volume mount dưới `/etc/hitechcloud-edge` (cấu hình, chứng chỉ, file sinh tự động) đều được theo dõi, và
mỗi volume là một mount riêng (không có mount lồng bên trong volume ConfigMap chỉ đọc). Đường dẫn `include` tương đối
tính từ `/etc/hitechcloud-edge`, ví dụ `include generated/*.conf;`.

Cổng trong pod không cần đặc quyền: 8080 (HTTP), 8443 (HTTPS, và UDP cho HTTP/3), 9180 (admin). Cổng admin được
công bố qua một Service ClusterIP riêng (`<tên>-metrics`), không bao giờ qua Service công khai.

## Image

| Image | Build từ | Libc | ModSecurity | Base |
|---|---|---|---|---|
| `ghcr.io/hitechcloudvn/hitechcloud-edge:<version>` | `Dockerfile.release`, binary phát hành | glibc (≥ 2.28) | có (v3, tĩnh) | `gcr.io/distroless/cc-debian12:nonroot` |
| cục bộ / CI (`docker build .`) | `Dockerfile`, từ mã nguồn | musl, tĩnh hoàn toàn | không | `gcr.io/distroless/static-debian12:nonroot` |

- Tag cho mỗi tag phát hành `vX.Y.Z`: `X.Y.Z`, `X.Y` và `latest` (bản thử như `X.Y.Z-rc.1` chỉ có tag của chính
  nó). Nền tảng: `linux/amd64`, `linux/arm64`. Production nên ghim digest (`image.digest`).
- Binary phát hành chỉ liên kết động với runtime C/C++ (glibc, libstdc++, libgcc_s), đúng phần mà base distroless
  `cc` bổ sung so với `static` (glibc 2.36, libstdc++ của GCC 12).
- Cả hai image: user `65532:65532`, không có shell, `ENTRYPOINT ["/usr/local/bin/hitechcloud-edge", "run"]`, `CMD`
  mặc định `-c /etc/hitechcloud-edge/hitechcloud-edge.conf --metrics 0.0.0.0:9180 --pid /tmp/hitechcloud-edge.pid
  --upgrade-sock /tmp/hitechcloud-edge-upgrade.sock`. Binary ingress controller `hitechcloud-edge-ingress` nằm trong
  cùng image khi được build.
- Kiểm tra image phát hành:

```sh
cosign verify ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 \
  --certificate-identity-regexp '^https://github.com/hitechcloudvn/hitechcloud-edge/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 -R hitechcloudvn/hitechcloud-edge
docker buildx imagetools inspect ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 --format '{{ json .SBOM }}'
```

- Không dùng Kubernetes:

```sh
docker run --rm -p 8080:8080 -p 9180:9180 ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1
docker run --rm -p 8080:8080 -v "$PWD/conf:/etc/hitechcloud-edge/conf:ro" ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1
docker run --rm -v "$PWD/conf:/etc/hitechcloud-edge/conf:ro" --entrypoint /usr/local/bin/hitechcloud-edge \
  ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf   # chỉ kiểm tra
```

## Bắt đầu nhanh với Helm

```sh
helm install edge oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge --version 1.4.1 \
  --namespace edge --create-namespace
kubectl -n edge get svc edge-hitechcloud-edge -w            # EXTERNAL-IP của load balancer
curl http://EXTERNAL-IP/                                     # hitechcloud-edge is running
```

Chart cũng được đính kèm vào mỗi GitHub release (`hitechcloud-edge-X.Y.Z.tgz`). Không có load balancer của cloud thì
dùng `--set service.type=NodePort` hoặc `ClusterIP` + `kubectl port-forward`. Tra cứu chart:
[charts/hitechcloud-edge/README.md](../../charts/hitechcloud-edge/README.md).

Cấu hình riêng, nguyên văn (`--set-file config=edge.conf` hoặc trong file values):

```yaml
config: |
  log_timezone utc;
  events {}
  http {
      log_format json escape=json '{"time":"$time_iso8601","remote_addr":"$remote_addr","request":"$edge_request_masked","status":$status}';
      access_log /dev/stdout json;
      server {
          listen 8080 default_server;
          server_name www.example.com;
          location / { proxy_pass http://app; }
      }
  }
```

Hoặc giữ cấu hình chart tự sinh và bổ sung bằng `configSnippets.http`, `configSnippets.server` và
`configSnippets.defaultLocation`.

## Bắt đầu nhanh với Kustomize

```sh
kubectl create namespace edge
kubectl -n edge apply -k deploy/kubernetes/base                     # Deployment + HPA, Service LoadBalancer
kubectl -n edge apply -k deploy/kubernetes/overlays/tls             # + HTTPS (Secret hitechcloud-edge-tls)
kubectl -n edge apply -k deploy/kubernetes/overlays/proxy-protocol  # sau load balancer dùng PROXY protocol
kubectl -n edge apply -k deploy/kubernetes/overlays/daemonset       # mỗi node một pod, externalTrafficPolicy Local
kubectl apply -k deploy/kubernetes/examples/headless-backend        # demo trong namespace edge-demo
```

File cấu hình nằm cạnh `kustomization.yaml` (`hitechcloud-edge.conf`) và được tạo thành ConfigMap `hitechcloud-edge`
**không** có hậu tố hash trong tên, nên sửa nó chỉ cập nhật file đã mount chứ không cuốn chiếu (rollout) lại pod. Các
overlay là ví dụ độc lập; muốn kết hợp (TLS + PROXY protocol) thì viết file cấu hình riêng trong một overlay. Base
dùng hành động `lifecycle.preStop.sleep` (Kubernetes ≥ 1.30); bỏ đi trên cluster cũ hơn.

## Ví dụ cấu hình

### Chứng chỉ TLS từ Secret

```sh
kubectl -n edge create secret tls www-example-com --cert=fullchain.pem --key=privkey.pem
helm upgrade --install edge ... --set tls.enabled=true --set tls.existingSecret=www-example-com
```

Secret được mount tại `/etc/hitechcloud-edge/tls/default/` (`tls.crt`, `tls.key`); chứng chỉ khác khai báo trong
`tls.extraSecrets` (`/etc/hitechcloud-edge/tls/<name>/`) và được chọn theo SNI từ khối `server` của chúng:

```
server {
    listen 8443 ssl;
    server_name www.example.org;
    ssl_certificate     /etc/hitechcloud-edge/tls/example-org/tls.crt;
    ssl_certificate_key /etc/hitechcloud-edge/tls/example-org/tls.key;
}
```

Khi gia hạn (cert-manager hoặc `kubectl apply`), file được thay tại chỗ; `run` nạp nóng như khi đổi cấu hình.
HTTP/3: `tls.http3: true` thêm `listen 8443 quic;` và cổng UDP trên Service (load balancer phải hỗ trợ Service trộn
TCP/UDP); quảng bá bằng `add_header Alt-Svc 'h3=":443"; ma=86400' always;`.

### Sau load balancer của cloud dùng PROXY protocol

Load balancer chèn header PROXY protocol (v1 hoặc v2) chứa địa chỉ thật của client. Bật nó ở load balancer
(annotation Service riêng của từng nhà cung cấp) và ở các listener:

```yaml
proxyProtocol:
  enabled: true
realIP:
  trustedCIDRs: [10.0.0.0/8]          # địa chỉ được phép gửi header (node / load balancer)
service:
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-proxy-protocol: "*"   # ví dụ: dùng annotation của nhà cung cấp
```

Cấu hình sinh ra:

```
set_real_ip_from 10.0.0.0/8;
real_ip_header proxy_protocol;
server {
    listen 8080 default_server proxy_protocol;
    listen 8443 ssl default_server proxy_protocol;
}
```

Khi đó `$remote_addr` là địa chỉ client; `$proxy_protocol_addr` và `$proxy_protocol_port` giữ giá trị trong header
([Cấu hình](configuration.md#proxy-protocol)). Chấp nhận phiên bản 1 và 2; header `LOCAL` (health check của một số
load balancer) được chấp nhận mà không có địa chỉ. Kết nối có header không tới trong vòng 5 giây sẽ bị đóng.
Mọi kết nối vào các cổng này phải bắt đầu bằng header: probe dùng cổng admin, nhưng `kubectl port-forward` và client
trong cluster gọi cổng 8080 sẽ lỗi — nếu cần, thêm một listener riêng không có `proxy_protocol` cho họ. Cách khác
không dùng PROXY protocol: `service.externalTrafficPolicy: Local` (giữ địa chỉ nguồn, traffic chỉ tới node có pod),
hoặc load balancer L7 với `realIP.trustedCIDRs` + `realIP.header: X-Forwarded-For`.

### Upstream trên headless Service (`resolve`)

```
http {
    resolver_interval 5s;
    upstream app {
        least_conn;
        server app-headless.default.svc.cluster.local:8080 resolve;
        keepalive 32;
    }
    server {
        listen 8080;
        location / {
            proxy_pass http://app;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }
    }
}
```

Headless Service (`clusterIP: None`) trả về qua DNS một địa chỉ cho mỗi pod sẵn sàng. Với `resolve`, edge phân giải
lại tên sau mỗi `resolver_interval` (cấp http hoặc upstream) và tự cân bằng tải giữa các pod (`least_conn`,
keepalive, health check thụ động), thay vì dồn hết vào cơ chế cân bằng theo kết nối của một ClusterIP. Scale backend
làm thay đổi nhóm mà không cần reload. Tên chưa phân giải được lúc khởi động cho nhóm rỗng (502) tới khi DNS trả lời.
Dùng tên đầy đủ (FQDN). Demo hoàn chỉnh: `deploy/kubernetes/examples/headless-backend/`.
Chi tiết: [Cấu hình](configuration.md#phân-giải-lại-tên-host-resolve).

Từ 1.4.0, backend HTTPS được xác minh mặc định (`proxy_ssl_verify on`). Backend dùng chứng chỉ tự ký (thường gặp bên
trong cluster) cần `proxy_ssl_trusted_certificate` chứa CA của chúng (ví dụ từ một Secret được mount) hoặc
`proxy_ssl_verify off;` — xem [Cấu hình](configuration.md#xác-minh-tls-upstream).

### Log JSON

- Access log: mỗi request một đối tượng JSON trên stdout:
  `log_format json escape=json '{...}'; access_log /dev/stdout json;` (mặc định trong chart, `accessLog: false` để
  tắt).
- Daemon/error log trên stderr, `--log-format json` (chart `logFormat: json`, mặc định) hoặc `text`; hoặc biến môi
  trường `EDGE_LOG_FORMAT`. Mỗi dòng một đối tượng: `{"time","level","target","msg"}`. `--log-timezone utc` (chart
  `logTimezone`). Xem [Log](logging.md#log-daemon--log-lỗi).

Cả hai luồng được container runtime thu thập (`kubectl logs`, Fluent Bit, Vector, ...).

### Metrics và ServiceMonitor

Listener admin (`--metrics 0.0.0.0:9180`) phục vụ `/metrics` định dạng Prometheus (tên có tiền tố
`hitechcloud_edge_`, gồm cả `hitechcloud_edge_ready`, `hitechcloud_edge_build_info{version}` và
`hitechcloud_edge_upstream_peers{upstream}`), `/healthz` (hoặc `/livez`), `/readyz` và `/status`
([Vận hành](operations.md#metrics-và-trạng-thái)). Với Prometheus Operator:

```yaml
metrics:
  serviceMonitor:
    enabled: true
    labels:
      release: prometheus      # khớp serviceMonitorSelector của Prometheus
```

Không có operator thì scrape Service `<tên>-metrics` hoặc thêm annotation `prometheus.io/*` qua
`metrics.service.annotations`. `/status` lộ trạng thái nội bộ: không để cổng admin tiếp xúc mạng không tin cậy (nó
không nằm trong Service công khai; `networkPolicy.adminFrom` giới hạn thêm).

## Probe

| Probe | Endpoint | Ý nghĩa |
|---|---|---|
| startup | `/healthz` trên admin, mỗi 2 s, tối đa 60 s | tiến trình đã chạy |
| liveness | `/healthz` | 200 khi tiến trình còn chạy |
| readiness | `/readyz`, mỗi 2 s, 1 lần lỗi | 200 khi đang phục vụ; 503 trong lúc bàn giao; sau SIGTERM các listener ngừng nhận kết nối nên probe nhận 503 hoặc bị từ chối kết nối |

Health check không bao giờ đi qua listener nhận traffic, nên vẫn chạy với PROXY protocol, server chỉ có TLS và mọi
cách bố trí `server_name`.

## Thời gian tắt êm (graceful shutdown)

Khi pod bị xoá (rollout, giảm số pod, drain node):

```
t = 0                 pod chuyển Terminating; việc gỡ endpoint bắt đầu lan truyền
                      (EndpointSlices -> kube-proxy / load balancer của cloud, thường vài giây)
0 .. P                preStop sleep (P = shutdown.preStopSleepSeconds, mặc định 5; Kubernetes >= 1.30)
P                     SIGTERM -> run chuyển tiếp; mọi listener ngừng nhận kết nối ngay
                      (kết nối mới bị từ chối, /readyz không còn trả lời)
P .. P+G              các request đang xử lý tiếp tục (G = shutdown.grace, mặc định 10)
P+G .. P+G+D          xả các request còn lại (D = shutdown.shutdownTimeout, tối đa, mặc định 30)
terminationGracePeriodSeconds (mặc định 60)  SIGKILL
```

Quy tắc: `terminationGracePeriodSeconds > P + G + D` (chart từ chối render nếu sai); chừa vài giây dự phòng. Vì server
ngừng nhận kết nối ngay khi nhận SIGTERM, **preStop sleep `P` là khoảng che thời gian lan truyền việc gỡ endpoint**:
nó phải đủ dài để mọi load balancer phía trước ngừng gửi kết nối mới. Tăng `D` nếu có upload/download dài. Kết nối
sống lâu (websocket, server-sent events) bị cắt tại `P + G + D`. Trên cluster cũ hơn 1.30 không có hành động `sleep`
và image không có shell để chạy `exec` sleep, nên kết nối tới trong lúc lan truyền sẽ bị từ chối: hãy nâng cấp
cluster hoặc chấp nhận một vài lần thử lại.

## Nạp nóng (hot reload)

1. Bạn đổi ConfigMap (`helm upgrade`, `kubectl apply -k`) hoặc Secret (gia hạn chứng chỉ).
2. Kubelet cập nhật volume tại chỗ: đổi symlink nguyên tử, thường trong vòng một phút (chu kỳ sync của kubelet +
   cache ConfigMap). Cập nhật một annotation của pod khiến kubelet sync pod đó ngay.
3. `hitechcloud-edge run` quét đệ quy `/etc/hitechcloud-edge` mỗi `--watch-interval` giây (chart `watchInterval`,
   mặc định 2) và phát hiện thay đổi.
4. Nó kiểm tra cấu hình mới như `hitechcloud-edge -t`. Nếu không hợp lệ, lỗi được ghi ra stderr và cấu hình đang chạy
   tiếp tục phục vụ (sửa ConfigMap; không có gì khởi động lại).
5. Nếu hợp lệ, một tiến trình server mới khởi động, nhận các socket đang lắng nghe qua upgrade socket
   (`--upgrade-sock /tmp/...`) và phục vụ kết nối mới; tiến trình cũ xả kết nối tối đa `--shutdown-timeout` giây rồi
   thoát. Pod và `restartCount` không đổi. Trong lúc bàn giao, tiến trình cũ có thể vẫn nhận kết nối trên socket dùng
   chung trong vài giây, nên cả hai phiên bản có thể cùng trả lời trong thời gian ngắn.

Giới hạn:

- Mount kiểu `subPath` không bao giờ được kubelet cập nhật (chart và Kustomize base không dùng).
- Trạng thái trong bộ nhớ bắt đầu rỗng ở tiến trình mới: nội dung `proxy_cache`/`fastcgi_cache`, bộ đếm `limit_req`
  và `limit_conn`, trạng thái health của upstream. Kết nối QUIC (HTTP/3) đang mở bị đóng; client kết nối lại.
- Trong lúc xả có hai tiến trình server cùng chạy: đặt giới hạn bộ nhớ đủ cho cả hai.
- Tham số dòng lệnh, biến môi trường, cổng trong pod spec và image cần rollout (`helm upgrade` tự làm). Muốn cuốn
  chiếu pod mỗi lần đổi cấu hình thì đặt `configChecksum: true`.
- Cổng listen mới trong cấu hình cũng cần `containerPorts`/cổng Service tương ứng.
- File nằm ngoài `/etc/hitechcloud-edge` (ví dụ luật ModSecurity hay cơ sở dữ liệu GeoIP mount ở chỗ khác) chỉ được
  theo dõi khi khai báo `--watch PATH` (chart `extraArgs`). Thay đổi được áp dụng khi tập file đứng yên thêm một chu
  kỳ; gửi `SIGHUP` tới PID 1 để buộc nạp lại.

## Mở rộng (scaling)

- Deployment + HPA (autoscaling/v2) theo CPU, mục tiêu mặc định 70 % (`autoscaling.enabled: true` trong chart; luôn
  có trong Kustomize base). Đặt CPU request (HPA tính mức sử dụng dựa
  trên nó) và đặt `threads` khớp với CPU limit hoặc request để pool worker vừa quota.
- Bộ nhớ là tín hiệu yếu với edge (cache tăng tới kích thước cấu hình); ưu tiên CPU và, nếu có metrics adapter, số
  request mỗi giây từ metric `hitechcloud_edge_*`.
- Giảm số pod từ từ (`autoscaling.behavior.scaleDown.stabilizationWindowSeconds: 300`) — mỗi pod bị gỡ phải xả kết
  nối của nó.
- PodDisruptionBudget mặc định `maxUnavailable: 1`; nếu dùng `minAvailable`, giữ nhỏ hơn số replica, nếu không việc
  drain node sẽ bị chặn.
- Chế độ DaemonSet (`kind: DaemonSet`) chạy một pod trên mỗi node được chọn; kết hợp
  `service.externalTrafficPolicy: Local` để giữ địa chỉ client và tránh thêm một chặng.

## Bảo mật

- Không chạy root `65532:65532`, `runAsNonRoot`, root file system chỉ đọc, `allowPrivilegeEscalation: false`, bỏ
  mọi capability, seccomp `RuntimeDefault`. Chỉ `/tmp` (emptyDir) ghi được. Cổng ≥ 1024 nên không cần
  `NET_BIND_SERVICE`.
- Token của service account không được mount (trừ khi bật ingress controller, vốn cần gọi API).
- NetworkPolicy tuỳ chọn: cổng traffic mở (hoặc `networkPolicy.ingressFrom`), cổng admin chỉ từ cùng namespace
  (hoặc `networkPolicy.adminFrom`), egress có thể giới hạn (`networkPolicy.egress`, tự thêm DNS).
- Bộ đếm XDP cần `CAP_BPF`/`CAP_NET_ADMIN` trên mạng của host; không dùng trong container.
- ModSecurity chỉ có trong image phát hành. Mount file luật bằng `extraVolumes`/`extraVolumeMounts` (ví dụ một
  ConfigMap tại `/etc/hitechcloud-edge/modsecurity`) và tham chiếu chúng trong cấu hình; đường dẫn audit log đặt bằng
  `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` (`extraEnv`), ví dụ `/dev/stderr`.

## Ingress controller (giai đoạn 2)

`ingressController.enabled: true` biến chart thành một Ingress controller:

- Sidecar `hitechcloud-edge-ingress` (cùng image) theo dõi các đối tượng Ingress `networking.k8s.io/v1` thuộc class
  `hitechcloud-edge` (mọi namespace, hoặc `ingressController.watchNamespace`), cùng các Secret và Service chúng tham
  chiếu, rồi ghi `/etc/hitechcloud-edge/generated/ingress.conf` và `generated/tls/*.pem` vào một emptyDir dùng chung
  với container edge. Cấu hình edge include `generated/*.conf` trong khối `http`; `run` nạp nóng mọi thay đổi.
- Chart tạo IngressClass `hitechcloud-edge` (controller `hitechcloud-edge.io/ingress-controller`, có thể đặt làm mặc
  định của cluster), ClusterRole/ClusterRoleBinding (get/list/watch trên ingresses, ingressclasses, services,
  secrets, endpointslices; update trên ingresses/status) và công bố địa chỉ của Service chính vào status của Ingress
  (`--publish-service`).

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: www
spec:
  ingressClassName: hitechcloud-edge
  tls:
    - hosts: [www.example.com]
      secretName: www-example-com
  rules:
    - host: www.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: app
                port:
                  number: 8080
```

Phạm vi MVP (phiên bản đầu của sidecar; tài liệu đầy đủ ở [ingress/README.md](../../ingress/README.md), tiếng Anh):
luật theo host và path (`Exact`, `Prefix`), TLS từ Secret, default backend, lọc theo class, địa chỉ trong status, và
các annotation có tiền tố `hitechcloud-edge.io/`: `ssl-redirect`, `proxy-body-size`, `proxy-connect-timeout`,
`proxy-read-timeout`, `proxy-send-timeout`, `backend-protocol`, `proxy-ssl-verify`, `rewrite-target`,
`whitelist-source-range`, `limit-rps`. Backend được ghi dạng `server <svc>.<ns>.svc.<domain>:<port> resolve;`, nên
headless Service được chia tải trên địa chỉ của các pod. Mọi thứ khác vẫn nằm trong cấu hình edge (ConfigMap), có thể
bao quanh hoặc bổ sung cho các server được sinh ra.

> **Lưu ý** Khác với bản thân edge, controller mặc định không xác minh backend HTTPS: với
> `backend-protocol: HTTPS` nó ghi `proxy_ssl_verify off;` trừ khi Ingress có
> `hitechcloud-edge.io/proxy-ssl-verify: "on"` (xác minh theo kho tin cậy của hệ thống).

Lộ trình (giai đoạn 3):

- Gateway API `HTTPRoute` (cùng listener `GatewayClass`/`Gateway`) bên cạnh Ingress.
- Lấy peer upstream từ EndpointSlice (không trễ do DNS, biết trạng thái sẵn sàng và đang dừng của từng endpoint).
- Bầu leader (Lease `coordination.k8s.io`) để chỉ một replica ghi status; Event Kubernetes cho các luật bị từ chối.
- Validating admission webhook (từ chối ngay các Ingress không hợp lệ hoặc xung đột).

## Kiểm thử

```sh
deploy/kubernetes/validate.sh       # helm lint + template, kustomize build, kubeconform (schema Kubernetes 1.31)
deploy/kubernetes/e2e/run.sh        # kind: cài đặt, proxy qua Service, /readyz, /metrics, nạp nóng,
                                    # cấu hình sai bị từ chối, restartCount giữ nguyên 0
deploy/kubernetes/e2e/ingress.sh    # kind: sidecar ingress controller
```

CI (`.github/workflows/kubernetes.yml`) chạy cả hai cho mọi pull request, build image cho amd64 và arm64; còn
`.github/workflows/release.yml` đăng image phát hành, chữ ký, provenance, SBOM và chart (xem
[CI/CD và phát hành](ci-release.md)).
