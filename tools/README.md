# Scanner plugins

Mỗi thư mục `tools/<name>/` là một scanner. `python tasks.py generate` sinh một step cho mỗi plugin trong `modules/generated/<target>-tools.yml`; lúc chạy, step chỉ thực thi khi tool được bật cho app trong `apps/registry.yaml` (`tools:` / `extra_tools:` / `image.tools`). Step gọi `scripts/run-tool.sh <name>`.

| Tool | Loại | Format | Mặc định |
|---|---|---|---|
| `gitleaks` | Secrets | `gitleaks` | ✔ |
| `semgrep` | SAST | `semgrep` | ✔ |
| `trivy` | SCA (dependencies) | `trivy` | ✔ |
| `checkov` | IaC misconfiguration | `sarif` | tuỳ chọn (`extra_tools: [checkov]`) |
| `trivy-image` | Container image (OS/lib CVE, secret trong layer) | `trivy` | ✔ cho image mà pipeline của app publish (xem [docs/image-scanning.md](../docs/image-scanning.md)) |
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
| `TOOL_TARGET` | | `source` (mặc định, scan bản checkout của repo app) hoặc `image` (scan `$IMAGE_TAR`, chạy ở stage `security_image`) |
| `TOOL_SCOPE` | | `full` (mặc định: mỗi report phủ toàn bộ), `history` (chỉ các commit của `SCAN_HISTORY_RANGE`) hoặc `baseline` (chỉ finding mới kể từ `SCAN_BASELINE_SHA`). Dùng để biết report có đầy đủ không khi đồng bộ sang DefectDojo: chỉ report đầy đủ mới được phép đóng finding cũ |
| `TOOL_DEFECTDOJO_SCAN_TYPE` | | Tên parser DefectDojo đọc `<tool>.json`, ví dụ `Gitleaks Scan`, `Semgrep JSON Report`, `Trivy Scan`, `SARIF`. Mặc định theo `TOOL_FORMAT` |
| `TOOL_SETTINGS` | | Các biến môi trường plugin đọc ngoài contract (ví dụ `SEMGREP_RULESETS`). Chỉ đặt được trong `settings` của registry; script scan nạp lại chúng từ registry trước khi chạy, nên pipeline của app không tiêm giá trị khác vào được. Registry từ chối setting không được plugin nào khai báo |
| `TOOL_DESCRIPTION` | | Mô tả ngắn |

**`run.sh`** được `scripts/run-tool.sh` gọi, với các biến môi trường liệt kê trong `tools/_template/run.sh`. Quy tắc:

1. Phải ghi report vào `$REPORT_FILE`.
2. **Exit 0 khi scan đã chạy được**, bất kể tìm thấy gì, vì gate mới là nơi quyết định pass/fail. Chỉ exit khác 0 khi không scan được. Khi đó gate sẽ fail closed.
3. Chạy tool bằng `docker_run` (trong `scripts/common.sh`) với image `$TOOL_IMAGE`. Không cài tool lúc runtime bằng `pip install` / `curl | sh`.
4. Mount `APP_DIR` read-only nếu tool không cần ghi. Không in secret ra log.
5. Tôn trọng `ALLOW_INLINE_SUPPRESSIONS`. Nếu tool có comment kiểu inline-ignore thì phải tắt được nó.
7. Ngay sau dòng `source .../common.sh`, khai báo `TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"` (như `_template`): ShellCheck trên agent coi `$TOOL` là biến chưa gán nếu thiếu dòng này.
8. Mọi biến môi trường plugin đọc (ngoài contract) phải được khai báo trong `TOOL_SETTINGS`. Đừng đọc biến tuỳ ý của pipeline: biến đó có thể bị pipeline của app tiêm vào.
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
3. Chạy `python tasks.py generate && python tasks.py check && python tasks.py test` (generate thêm step cho tool vào `modules/generated/`), rồi tạo PR vào cisd-security.
4. Phát hành envelope mới (step của tool nằm trong template, xem [docs/releasing.md](../docs/releasing.md)).
5. Bật tool cho các app đã dùng release mới, qua `extra_tools: [hadolint]`.
6. Nếu muốn rollout an toàn, thêm switch `action: audit` cho tool trong `policies/switches.yaml` vài ngày, hoặc đặt `warn_on` trước.
