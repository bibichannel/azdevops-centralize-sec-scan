# Security gate: policy, exception, kill switch và chống bypass

## 1. Thang severity chung

Gate quy mọi finding về một thang duy nhất `CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN`:

| Tool | Severity gốc | Quy đổi |
|---|---|---|
| Gitleaks | (không có) | Mọi secret → `CRITICAL` |
| Semgrep | `ERROR` / `WARNING` / `INFO` | `HIGH` / `MEDIUM` / `LOW` (nếu rule đã dùng `CRITICAL/HIGH/MEDIUM/LOW` thì giữ nguyên) |
| Trivy | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `UNKNOWN` | Giữ nguyên |

Tool dạng SARIF (ví dụ Checkov) dùng `security-severity` (điểm CVSS): ≥9 là CRITICAL, ≥7 là HIGH, ≥4 là MEDIUM, >0 là LOW. Nếu không có điểm này thì dùng `level`: `error` là HIGH, `warning` là MEDIUM, `note` là LOW.

**Mọi tool đang chạy đều phải có entry** trong `policies/security-gates.yaml`, nếu không gate sẽ fail closed. Ngưỡng có thể override theo từng app trong `policies/repos/<app>.yaml`. Policy, exception và switch đều được đọc từ `main` của cicd-security ở mỗi lần chạy.

Mỗi tool trong `policies/security-gates.yaml` có:

- `fail_on`: các mức chặn pipeline (và chặn merge ở PR).
- `warn_on`: các mức hiện thành warning, không chặn.
- Các mức còn lại chỉ xuất hiện trong report/artifact.
- Riêng Trivy có thêm `unfixed_is_warning: true`: CVE chưa có bản vá sẽ chỉ là warning, vì dev không thể sửa bằng cách nâng version.

## 2. Enforce / audit

```yaml
enforcement:
  pr: enforce
  ci: enforce
  full: enforce
```

Khi mới rollout, có thể để `pr: audit` 1–2 tuần. Trong thời gian đó dev vẫn thấy lỗi nhưng không bị chặn. Sau đó chuyển sang `enforce`.

Lưu ý: lỗi của scanner (thiếu report, tool crash) **luôn** làm fail gate, kể cả ở chế độ audit.

## 3. Phạm vi scan theo từng chế độ

| Mode | Secrets (Gitleaks) | SAST (Semgrep) | Dependencies (Trivy) |
|---|---|---|---|
| `pr` | Các commit trong `merge-base(main)..merge-commit` (`SCAN_HISTORY_RANGE`) | Chỉ lỗi **mới** so với `main` (`--baseline-commit`) | Toàn bộ manifest hiện tại |
| `ci` trên `dev` | Các commit trên `dev` chưa có trong `main` | Chỉ lỗi mới so với `main` | Toàn bộ |
| `ci` trên `main` | Các commit vừa merge (`<sha>~1..<sha>`) | Toàn bộ code | Toàn bộ |
| `full` | Toàn bộ git history | Toàn bộ code | Toàn bộ |

Có thể tắt chế độ diff-aware bằng setting `DIFF_AWARE: false` của app trong `apps/registry.yaml`. Khi đó PR sẽ bị chặn bởi mọi lỗi SAST hiện có, kể cả lỗi cũ.

Trivy không có chế độ diff-aware: nếu `main` đang có CVE CRITICAL thì mọi PR đều bị chặn cho đến khi CVE đó được sửa hoặc có exception. Đây là hành vi cố ý.

## 4. Quy trình xin exception

1. Dev mở run bị fail → artifact `security-reports-N` → `gate-result.json`, và tìm finding cần xin exception (trường `fingerprints`, `rule_id`).
2. Dev tạo ticket mô tả lý do (false positive, rủi ro đã được chấp nhận, kế hoạch fix).
3. Security team tạo PR vào cicd-security: exception riêng cho một app thì đặt ở `policies/exceptions/<app>.yaml` (tự động chỉ áp dụng cho app đó), exception chung thì đặt ở `policies/exceptions.yaml`:

```yaml
exceptions:
  - tool: trivy
    id: CVE-2020-14343
    package: PyYAML
    repos: [dev-01]
    reason: "Không gọi yaml.load với input không tin cậy; nâng cấp trong SEC-123"
    ticket: SEC-123
    approved_by: "nguyen.van.a (Security)"
    expires: 2027-01-31
```

4. Pipeline `selftest` kiểm tra exception:
   - Có đủ trường bắt buộc.
   - Thời hạn ≤ `max_validity_days` (mặc định 90 ngày).
   - Exception gitleaks phải dùng `fingerprint`.
5. Sau khi merge vào `main`, chạy lại PR của dev (bấm **Re-queue** policy) hoặc pipeline của app. Exception có hiệu lực ngay, kể cả với app pin envelope theo tag (cấu hình luôn được đọc từ `main`, xem [releasing.md](releasing.md)). Finding sẽ hiện ở mục *Suppressed by approved exception*.
6. Khi hết hạn, exception tự động không còn áp dụng và được liệt kê ở mục *Expired exceptions* trong summary.

Các điều kiện match: `tool` bắt buộc. Ngoài ra có `id` (rule/CVE), `fingerprint`, `path` (glob), `package`, `repos`. Tất cả điều kiện được khai báo phải khớp cùng lúc.

Fingerprint của gitleaks có 2 dạng:

- `commit:file:rule:line`
- `file:rule:line`

Nên dùng dạng thứ hai nếu team dùng squash merge, vì squash merge làm commit SHA thay đổi.

**Với secret thật:** exception KHÔNG phải cách xử lý. Phải **rotate/revoke secret ngay**, xoá khỏi code, và nếu cần thì rewrite history. Exception chỉ dành cho false positive (token giả trong test, v.v.).

## 5. Kill switch

Exception dành cho **từng finding**. Kill switch dành cho **sự cố**: scanner mới nâng version báo false positive hàng loạt, image của scanner hỏng, một rule làm cả app bị chặn trong lúc cần hotfix. Switch nằm ở `policies/switches.yaml`, có người duyệt và hạn tối đa **30 ngày**, và có hiệu lực ngay ở lần chạy tiếp theo sau khi merge vào `main`.

| Phạm vi | `action: audit` | `action: off` |
|---|---|---|
| `tool` + `rule` | Finding của rule đó không chặn (thành warning) | Finding của rule đó bị bỏ qua (suppressed) |
| `tool` | Finding của tool không chặn | Tool **không chạy** (dùng khi image scanner hỏng) |
| `app` | Cả app chạy ở chế độ audit | *(không cho phép, phải nêu tool)* |
| `app` + `tool` (+ `rule`) | Như trên nhưng chỉ cho một app | Như trên nhưng chỉ cho một app |

```yaml
switches:
  - tool: semgrep
    rule: python.lang.security.audit.dangerous-subprocess-use
    action: off          # YAML đọc `off` không có ngoặc là false, gate vẫn hiểu đúng
    reason: "Semgrep 1.168 báo sai mọi lệnh subprocess (INC-1234)"
    approved_by: security-lead@example.com
    expires: 2026-12-20
```

- Switch **không tắt được fail-closed**: scanner lỗi vẫn làm gate fail. Nếu image của scanner hỏng, dùng `action: off` cho tool đó.
- Mọi switch đang hiệu lực hiện trong summary của gate (*Kill switches in effect*), trong `metrics.json` và trong compliance audit. Switch hết hạn tự mất tác dụng; audit nhắc xoá.
- `selftest` từ chối switch thiếu người duyệt, quá 30 ngày, tool/app không tồn tại, hoặc `off` cho cả app.

## 6. Các cơ chế chống bypass

| Cách có thể thử bypass | Cách xử lý |
|---|---|
| Thêm `.gitleaksignore`, `.semgrepignore`, `.trivyignore` vào repo app | `prepare-target.sh` xoá các file khai báo trong `TOOL_SUPPRESSION_FILES` của mỗi tool đang bật, trong một commit local (không push) trước khi scan, ghi warning, và liệt kê trong summary |
| Comment `gitleaks:allow` / `# nosemgrep` | Bị bỏ qua (`--ignore-gitleaks-allow`, `--disable-nosem`). Có thể bật lại qua setting `ALLOW_INLINE_SUPPRESSIONS: true` |
| Thêm `.gitleaks.toml` / `trivy.yaml` / `.checkov.yaml` riêng vào repo app | Pipeline luôn truyền `--config` trỏ vào `tools/<tool>/` của cicd-security, và các file này cũng nằm trong `TOOL_SUPPRESSION_FILES` |
| Xoá file manifest để Trivy "không thấy gì" | Fail nếu không tìm thấy manifest hoặc lock file (`TRIVY_REQUIRE_MANIFEST: true`) |
| Làm scanner crash hoặc timeout | Gate fail closed (`<tool>.status` ≠ 0 hoặc thiếu report) |
| Bỏ stage bảo mật khỏi pipeline của app | Envelope luôn tự thêm; pipeline không extends envelope thì không qua được Required template check, và compliance audit báo lỗi |
| `condition: always()` hoặc `dependsOn: []` trên stage build/deploy | Envelope ghép `security_source` (và `security_image` cho deploy) vào `dependsOn` và bọc `condition` bằng `succeeded(...)` |
| Đặt job `deployment` trong `buildStages` để deploy trước khi scan image | Envelope dừng run ở bước compile; job template giấu deploy thì compliance audit phát hiện trên YAML đã expand |
| Truyền `appName` của app khác (đang ở chế độ audit) | `resolve_app.py` đối chiếu URL repo đang chạy với registry, sai thì fail |
| Đặt biến pipeline `ALLOW_INLINE_SUPPRESSIONS=true`, `TRIVY_CACHE_DIR=<DB giả>`, `SEMGREP_RULESETS=...` | Mọi setting mà scanner đọc được nạp lại từ registry (`CICD_SETTINGS_FILE`) ngay trước khi scan, ghi đè giá trị bị tiêm |
| Đặt biến `BASH_ENV`, `LD_PRELOAD`, `PYTHONPATH`, `DOCKER_HOST`, `PIP_INDEX_URL`, `PATH` | Biến cấp job của module ghi đè thành rỗng; `pip install --isolated` bỏ qua `PIP_*`; `common.sh` bỏ các mục `PATH` trỏ vào checkout của app |
| Trỏ alias `security` sang repo giả có `templates/envelope.yml` | Required template check kiểm tra repo + ref + path; compliance audit kiểm tra tên repo của resource |
| Pin envelope cũ hoặc `refs/heads/<nhánh>` | Compliance audit (`allowed_envelope_refs`) và Required template check (ref) |
| Đổi đường dẫn YAML của pipeline trong UI sang file khác | Compliance audit: lần chạy gần nhất không có stage bảo mật; khoá quyền *Edit build pipeline* |
| Sửa `azure-pipelines.yml` | Required reviewer (Security) trên path đó; audit liệt kê mọi commit sửa file |
| Image deploy khác image đã scan | `save-image` ghi sha256; khuyến nghị deploy bằng chính artifact đã scan (`docker load`) |
| Trỏ Build Validation của repo khác vào pipeline PR | `prepare-target.sh` so sánh project + repo của PR với repo được checkout |
| Sửa YAML/policy trong cicd-security | Branch policy, 2 reviewer Security, `selftest`, quyền repo/pipeline (xem setup, mục 6) |
| Push thẳng vào `main` của app | Branch policy trên `main` chặn |

**Giới hạn thật sự:** envelope chạy trong pipeline mà team app có quyền sửa, nên nó không phải sandbox trước một người cố ý phá và có quyền admin project. Bảo đảm cuối cùng là các lớp mà team app không sửa được: PR gate do security sở hữu, required reviewer, Required template check, và compliance audit hằng ngày. Project Administrator của project app luôn xoá được branch policy; hãy giới hạn số người có quyền này và theo dõi Auditing log.

## 7. Đọc kết quả

- **Tab Extensions / Summary của run:** bảng *Security gate* gồm các mục blocking, warning, suppressed, expired exceptions và các file suppress đã bị bỏ qua.
- **Annotations:** mỗi finding blocking hoặc warning là một error/warning trong log, kèm file và dòng.
- **Artifact `security-reports-<stage>-<attempt>`:** gồm report gốc của từng tool, `gate-result.json` (kết quả đã chuẩn hoá, có fingerprint), `scan-context.json` (đã scan commit nào, phạm vi ra sao), `resolved.json` (tool và settings đã áp dụng), `metrics.json` (telemetry: thời gian từng tool, quyết định, switch), `sbom/*.cdx.json` và `security-summary.md`.
- **Tab Scans** (cần extension *SARIF SAST Scans Tab*): đọc artifact `CodeAnalysisLogs` (SARIF của Semgrep và Trivy, cả source và image).
