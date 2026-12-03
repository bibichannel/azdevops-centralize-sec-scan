# Build image + image scanning (không cần registry)

Flow cho các app có khối `image:` trong `apps/registry.yaml`. Các stage chạy **tuần tự**, stage sau chỉ bắt đầu khi stage trước thành công:

```
push lên dev/main (hoặc lịch full scan)
  │
  ▼
Stage 1 · Source security ──────────────────────────────────────────────
  prepare-target.sh  → xác định commit cần scan → output prepare.SCAN_TARGET_SHA
  gitleaks, semgrep, trivy (fs)  → GATE 1 (policies/security-gates.yaml)
  │ fail → dừng, không build
  ▼
Stage 2 · Build image ──────────────────────────────────────────────────
  checkout-target.sh → checkout ĐÚNG commit Stage 1 đã scan
  build-image.sh     → docker build --pull → docker save → image.tar
  publish pipeline artifact "image-<app>" (image.tar + image-metadata.json)
  │
  ▼
Stage 3 · Image security ───────────────────────────────────────────────
  download artifact → prepare-image-scan.sh
  trivy-image  (trivy image --input image.tar: OS + language packages + secrets)
  → GATE 2 (tools.trivy-image trong policy)
```

## Bật cho một app

```yaml
# apps/registry.yaml
apps:
  - name: dev-01
    image:
      dockerfile: Dockerfile   # đường dẫn tương đối từ gốc repo (mặc định: Dockerfile)
      context: .               # build context (mặc định: .)
      # name: dev-01           # tên image local (mặc định: tên app)
      # tools: [trivy-image]   # các scanner cho image (mặc định)
      # modes: [ci, full]      # pipeline nào build + scan image (mặc định)
```

Sau đó chạy `python tasks.py generate && python tasks.py check`. Các pipeline `sec-dev-01-ci` và `sec-dev-01-full` sẽ chuyển sang dùng `templates/secure-build.yml` (3 stage). Pipeline PR vẫn chỉ scan source, trừ khi bạn thêm `pr` vào `modes`.

Không cần tạo lại pipeline trên Azure DevOps, vì đường dẫn file YAML không đổi.

## Ngưỡng của Gate 2

```yaml
# policies/security-gates.yaml
trivy-image:
  fail_on: [CRITICAL]
  warn_on: [HIGH]
  unfixed_is_warning: true
```

| Finding trong image | Kết quả |
|---|---|
| CVE CRITICAL **đã có bản vá** (nâng base image / package là sửa được) | **blocking** |
| CVE CRITICAL **chưa có bản vá** | warning, vì dev chưa thể làm gì |
| CVE HIGH | warning |
| Secret nằm trong layer của image (file `.env`, key, …) | **blocking** |

Có thể chỉnh riêng cho từng app trong `policies/repos/<app>.yaml`. Exception dùng `tool: trivy-image` như các tool khác.

Có thể đổi scanner của Trivy cho từng app bằng setting `TRIVY_IMAGE_SCANNERS` (mặc định `vuln,secret`).

## Vì sao làm như vậy

- **Build đúng commit đã scan.** Stage 2 không resolve lại branch hay PR ref, mà checkout `SCAN_TARGET_SHA` do Stage 1 publish dưới dạng output variable. Nếu dev push thêm trong lúc pipeline đang chạy, image vẫn được build từ đúng code đã qua Gate 1.
- **Scan đúng image đã build.** Image được `docker save` thành artifact và Stage 3 scan chính file tar đó. Không có bước build lại.
- **`--pull` khi build:** luôn lấy base image mới nhất của tag, để thấy được các bản vá mới.
- **Stage thay vì step:** đây là các giai đoạn nối tiếp, có artifact truyền giữa chúng, và stage sau chỉ chạy khi gate trước pass. Đó đúng là việc stage được thiết kế để làm (xem [design-decisions.md](design-decisions.md), ADR-4). Bên trong mỗi stage vẫn là 1 job, nhiều step.
- **Full scan hằng tuần cũng build lại image:** CVE mới của base image xuất hiện theo thời gian, kể cả khi code không đổi.

## Giới hạn của bản demo (chưa có registry)

- **Image tar khá nặng** (vài trăm MB) và được lưu theo retention của pipeline artifact. Hãy đặt retention ngắn cho các pipeline này.
- **Chưa promote, ký hay deploy.** Khi có registry, flow nên mở rộng thành: push vào registry *quarantine* theo digest → scan → promote đúng digest sang registry release → ký (cosign/notation) → deploy theo digest. Ngoài ra nên dùng **Required template check** trên service connection của registry release.
- **Build chạy trên agent của pipeline sec-01.** Khi chuyển sang mô hình team tự sở hữu pipeline build/deploy, nên để pipeline của team `extends` một template của sec-01, kết hợp Required template check.

## Thêm scanner cho image

Tương tự [tools/README.md](../tools/README.md), nhưng đặt `TOOL_TARGET=image` trong `tool.env` và đọc `$IMAGE_TAR` trong `run.sh`. Ví dụ: Grype, hay Syft để sinh SBOM. Sau đó khai báo tool trong `image.tools` của app.

Generator sẽ báo lỗi nếu bạn đặt tool scan image vào danh sách scan source hoặc ngược lại.

## Thử nhanh

`examples/dev-01-smoke/Dockerfile` dùng base image đã hết hạn hỗ trợ và PyYAML 5.3. Copy thư mục này vào một nhánh của dev-01 (Dockerfile ở gốc repo), rồi push lên `dev`.

Kết quả mong đợi:
- Stage 1 fail, vì Semgrep và Trivy fs bắt lỗi trong code và dependency.
- Muốn xem Stage 3 hoạt động: tạm đặt `policies/repos/dev-01.yaml` với `enforcement: {ci: audit}` để Gate 1 không chặn. Khi đó Stage 3 sẽ liệt kê các CVE của base image.
