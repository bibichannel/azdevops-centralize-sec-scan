# Scanner plugins

Mỗi thư mục `tools/<name>/` là một scanner. Pipeline chạy các tool được liệt kê cho từng app trong `apps/registry.yaml` (`tools:` / `extra_tools:`) theo đúng thứ tự khai báo, thông qua `scripts/run-tool.sh <name>`.

| Tool | Loại | Format | Mặc định |
|---|---|---|---|
| `gitleaks` | Secrets | `gitleaks` | ✔ |
| `semgrep` | SAST | `semgrep` | ✔ |
| `trivy` | SCA (dependencies) | `trivy` | ✔ |
| `checkov` | IaC misconfiguration | `sarif` | tuỳ chọn (`extra_tools: [checkov]`) |
| `trivy-image` | Container image (OS/lib CVE, secret trong layer) | `trivy` | khi app có khối `image:` (xem [docs/image-scanning.md](../docs/image-scanning.md)) |
| `_template` | khung mẫu, không bao giờ được chạy | — | — |

## Contract

```
tools/<name>/
├── tool.env      # bắt buộc
├── run.sh        # bắt buộc
└── ...           # config của tool, được mount read-only vào /cfg
```

**`tool.env`** gồm các dòng `KEY=VALUE` (được bash `source` và được gate đọc):

| Key | Bắt buộc | Ý nghĩa |
|---|---|---|
| `TOOL_IMAGE` | ✔ | Image đã pin version, nên pin theo digest. Không dùng `:latest` |
| `TOOL_FORMAT` | ✔ | Parser của gate: `sarif` (mọi tool xuất SARIF 2.1.0), hoặc `gitleaks`, `semgrep`, `trivy` |
| `TOOL_SUPPRESSION_FILES` | | Các file trong repo app có thể làm tool im lặng. `prepare-target.sh` vô hiệu hoá chúng ở mọi cấp thư mục |
| `TOOL_TARGET` | | `source` (mặc định, scan bản checkout của repo app) hoặc `image` (scan `$IMAGE_TAR`, chạy ở stage *Image security*) |
| `TOOL_DESCRIPTION` | | Mô tả ngắn |

**`run.sh`** được `scripts/run-tool.sh` gọi, với các biến môi trường liệt kê trong `tools/_template/run.sh`. Quy tắc:

1. Phải ghi report vào `$REPORT_FILE`.
2. **Exit 0 khi scan đã chạy được**, bất kể tìm thấy gì, vì gate mới là nơi quyết định pass/fail. Chỉ exit khác 0 khi không scan được. Khi đó gate sẽ fail closed.
3. Chạy tool bằng `docker_run` (trong `scripts/common.sh`) với image `$TOOL_IMAGE`. Không cài tool lúc runtime bằng `pip install` / `curl | sh`.
4. Mount `APP_DIR` read-only nếu tool không cần ghi. Không in secret ra log.
5. Tôn trọng `ALLOW_INLINE_SUPPRESSIONS`. Nếu tool có comment kiểu inline-ignore thì phải tắt được nó.
6. Tool hỗ trợ scan theo diff thì dùng `SCAN_BASELINE_SHA`, tool scan git history thì dùng `SCAN_HISTORY_RANGE`.

Với format `sarif`, gate lấy severity theo thứ tự sau:

1. `properties["security-severity"]` (điểm CVSS) của result hoặc của rule: ≥9 là CRITICAL, ≥7 là HIGH, ≥4 là MEDIUM, >0 là LOW.
2. Nếu không có điểm CVSS thì dùng `level`: `error` là HIGH, `warning` là MEDIUM, `note` là LOW, `none` là INFO.

Các result bị tool tự đánh dấu suppressed (ví dụ do inline comment) vẫn được tính như finding bình thường. Exception chỉ được khai báo trong `policies/exceptions*.yaml`.

## Thêm một tool mới (ví dụ `hadolint`)

1. `cp -r tools/_template tools/hadolint`, rồi sửa `tool.env` và `run.sh`.
2. Thêm ngưỡng vào `policies/security-gates.yaml`:
   ```yaml
   tools:
     hadolint:
       enabled: true
       fail_on: [CRITICAL, HIGH]
       warn_on: [MEDIUM]
   ```
   Một tool chưa có policy thì **không được phép chạy**: gate báo lỗi, và lệnh `python tasks.py check` cũng fail.
3. Bật tool cho các app cần dùng trong `apps/registry.yaml`, qua `extra_tools: [hadolint]` hoặc thêm vào `defaults.tools` để áp dụng cho mọi app.
4. Chạy `python tasks.py generate && python tasks.py check && python tasks.py test`, rồi tạo PR vào sec-01.
5. Nếu muốn rollout an toàn, đặt `enforcement` của app đó sang `audit` trong `policies/repos/<app>.yaml` khoảng 1–2 tuần.
