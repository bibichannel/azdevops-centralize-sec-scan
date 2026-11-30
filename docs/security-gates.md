# Security gate: policy, exception và chống bypass

## 1. Thang severity chung

Gate quy mọi finding về một thang duy nhất `CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN`:

| Tool | Severity gốc | Quy đổi |
|---|---|---|
| Gitleaks | (không có) | Mọi secret → `CRITICAL` |
| Semgrep | `ERROR` / `WARNING` / `INFO` | `HIGH` / `MEDIUM` / `LOW` (nếu rule đã dùng `CRITICAL/HIGH/MEDIUM/LOW` thì giữ nguyên) |
| Trivy | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `UNKNOWN` | Giữ nguyên |

Tool dạng SARIF (ví dụ Checkov) dùng `security-severity` (điểm CVSS): ≥9 là CRITICAL, ≥7 là HIGH, ≥4 là MEDIUM, >0 là LOW. Nếu không có điểm này thì dùng `level`: `error` là HIGH, `warning` là MEDIUM, `note` là LOW.

**Mọi tool đang chạy đều phải có entry** trong `policies/security-gates.yaml`, nếu không gate sẽ fail closed. Ngưỡng có thể override theo từng app trong `policies/repos/<app>.yaml`.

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
3. Security team tạo PR vào sec-01: exception riêng cho một app thì đặt ở `policies/exceptions/<app>.yaml` (tự động chỉ áp dụng cho app đó), exception chung thì đặt ở `policies/exceptions.yaml`:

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
5. Sau khi merge, chạy lại PR của dev (bấm **Re-queue** policy). Finding sẽ hiện ở mục *Suppressed by approved exception*.
6. Khi hết hạn, exception tự động không còn áp dụng và được liệt kê ở mục *Expired exceptions* trong summary.

Các điều kiện match: `tool` bắt buộc. Ngoài ra có `id` (rule/CVE), `fingerprint`, `path` (glob), `package`, `repos`. Tất cả điều kiện được khai báo phải khớp cùng lúc.

Fingerprint của gitleaks có 2 dạng:

- `commit:file:rule:line`
- `file:rule:line`

Nên dùng dạng thứ hai nếu team dùng squash merge, vì squash merge làm commit SHA thay đổi.

**Với secret thật:** exception KHÔNG phải cách xử lý. Phải **rotate/revoke secret ngay**, xoá khỏi code, và nếu cần thì rewrite history. Exception chỉ dành cho false positive (token giả trong test, v.v.).

## 5. Các cơ chế chống bypass

| Cách dev có thể thử bypass | Cách sec-01 xử lý |
|---|---|
| Thêm `.gitleaksignore`, `.semgrepignore`, `.trivyignore` vào repo app | `prepare-target.sh` xoá các file khai báo trong `TOOL_SUPPRESSION_FILES` của mỗi tool đang bật, trong một commit local (không push) trước khi scan, ghi warning, và liệt kê trong summary |
| Comment `gitleaks:allow` / `# nosemgrep` | Bị bỏ qua (`--ignore-gitleaks-allow`, `--disable-nosem`). Có thể bật lại qua setting `ALLOW_INLINE_SUPPRESSIONS: true` |
| Thêm `.gitleaks.toml` / `trivy.yaml` / `.checkov.yaml` riêng vào repo app | Pipeline luôn truyền `--config` trỏ vào `tools/<tool>/` của sec-01, và các file này cũng nằm trong `TOOL_SUPPRESSION_FILES` nên bị vô hiệu hoá |
| Xoá file manifest để Trivy "không thấy gì" | Fail nếu không tìm thấy manifest hoặc lock file (`TRIVY_REQUIRE_MANIFEST: true`) |
| Làm scanner crash hoặc timeout | Gate fail closed (`<tool>.status` ≠ 0 hoặc thiếu report) |
| Trỏ Build Validation của repo khác vào pipeline này | `prepare-target.sh` so sánh repo của PR với repo được checkout và fail nếu khác nhau |
| Sửa YAML/policy trong sec-01 | Branch policy + required reviewers Security + quyền repo/pipeline (xem setup, mục 6) |
| Push thẳng vào `main` | Branch policy trên `main` chặn |

## 6. Đọc kết quả

- **Tab Extensions / Summary của run:** bảng *Security gate* gồm các mục blocking, warning, suppressed, expired exceptions và các file suppress đã bị bỏ qua.
- **Annotations:** mỗi finding blocking hoặc warning là một error/warning trong log, kèm file và dòng.
- **Artifact `security-reports-<attempt>`:** gồm `gitleaks.json`, `semgrep.json`, `trivy.json` (report gốc), `gate-result.json` (kết quả đã chuẩn hoá, có fingerprint), `scan-context.json` (đã scan commit nào, phạm vi ra sao) và `security-summary.md`.
- **Tab Scans** (cần extension *SARIF SAST Scans Tab*): đọc artifact `CodeAnalysisLogs` (SARIF của Semgrep và Trivy).
