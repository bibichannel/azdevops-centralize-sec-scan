# Mở rộng: thêm app repo, thêm security tool

## 1. Thêm một app repo

Ví dụ: onboard `dev-05`, repo trên Azure tên `orders-api`, nằm ở project `Shop`, dùng nhánh `develop`, có Terraform.

**Bước 1 — Khai báo trong `apps/registry.yaml`:**

```yaml
apps:
  # ...
  - name: dev-05
    repository: orders-api     # bỏ qua nếu tên repo == name
    project: Shop              # bỏ qua nếu dùng defaults.project
    ci_branches: [develop, main]
    extra_tools: [checkov]
    settings:
      SEMGREP_RULESETS: [p/python, p/flask]
```

**Bước 2 — Sinh pipeline và kiểm tra:**

```bash
python tasks.py generate   # tạo apps/dev-05/security-{pr,ci,full}.yml
python tasks.py check
```

**Bước 3 — (Tuỳ chọn) Rollout mềm:** tạo `policies/repos/dev-05.yaml` với `enforcement: {pr: audit, ci: audit}` để team có 1–2 tuần dọn backlog trước khi bị chặn merge.

**Bước 4 — Tạo PR vào sec-01** → `selftest` pass → merge.

**Bước 5 — Onboard trên Azure DevOps:**

```bash
python3 scripts/onboard_azure.py --org https://dev.azure.com/<org> --sec-project <project-của-sec-01> --app dev-05            # xem trước lệnh
python3 scripts/onboard_azure.py --org https://dev.azure.com/<org> --sec-project <project-của-sec-01> --app dev-05 --apply    # thực thi
```

Script sẽ:
- Tạo 3 pipeline `sec-dev-05-{pr,ci,full}` trong folder `\security\dev-05` **của project chứa app** (ở đây là `Shop`). Nếu project này khác project của sec-01, cần cấp thêm quyền đọc chéo project (xem [setup-azure-devops.md](setup-azure-devops.md#10-app-repo-nằm-ở-project-khác-với-sec-01)).
- Gắn Build Validation (Required) vào `main` của `orders-api`.

Các bước vẫn phải làm tay:
- Cấp quyền Read trên repo cho build service.
- Bấm **Permit** ở lần chạy đầu tiên.

Xem [setup-azure-devops.md](setup-azure-devops.md) mục 4–5.

> Script onboarding được viết theo tài liệu `az devops` nhưng **chưa chạy với organization thật**. Hãy chạy chế độ preview trước, rồi kiểm tra lại branch policy trong UI sau lần đầu.

### Bỏ một app

1. Xoá entry trong registry.
2. Xoá `apps/<app>/`, `policies/repos/<app>.yaml` và `policies/exceptions/<app>.yaml`. Nếu còn sót, `python tasks.py check` sẽ báo file mồ côi.
3. Trên Azure: xoá 3 pipeline và branch policy.

### Vì sao mỗi app có 3 file pipeline riêng?

Azure DevOps bắt buộc repository resource (`name:`) và `trigger` của nó phải được **viết cố định trong file YAML**, không lấy được từ biến hay template parameter. Vì vậy không thể có một pipeline duy nhất tự "biết" repo nào đã trigger nó mà vẫn giữ được trigger và Build Validation đúng cho từng repo.

Các file này rất mỏng (khoảng 40 dòng, chỉ chứa resource và tham số) và được **sinh tự động** từ registry. Toàn bộ logic nằm ở `templates/` và `scripts/`, nên sửa một chỗ là áp dụng cho mọi app.

Lợi ích đi kèm:
- Lịch sử run, quyền truy cập và notification tách riêng theo từng app.
- Một app bị lỗi cấu hình không ảnh hưởng app khác.

### Cấu hình theo app

| Muốn khác nhau theo app | Đặt ở đâu |
|---|---|
| Nhánh trigger CI, default branch, project, pool, timeout, lịch full scan | `apps/registry.yaml` |
| Danh sách tool | `apps/registry.yaml` (`tools` thay thế toàn bộ, `extra_tools` thêm vào) |
| Build và scan container image | `apps/registry.yaml` → khối `image:` ([image-scanning.md](image-scanning.md)) |
| Rulesets Semgrep, diff-aware, bắt buộc manifest, … | `apps/registry.yaml` → `settings` (được export thành env var cho mọi tool) |
| Ngưỡng fail/warn, enforce/audit | `policies/repos/<app>.yaml` |
| Exception | `policies/exceptions/<app>.yaml` (chỉ áp dụng cho app đó) |

Các key `settings` chuẩn:

| Key | Mặc định | Ý nghĩa |
|---|---|---|
| `DIFF_AWARE` | `true` | PR và nhánh feature chỉ báo lỗi mới (cho tool hỗ trợ diff-aware, như Semgrep) |
| `ALLOW_INLINE_SUPPRESSIONS` | `false` | Có chấp nhận `gitleaks:allow` / `nosemgrep` hay không |
| `SEMGREP_RULESETS` | `[p/python]` | Rulesets trên registry, ví dụ `p/javascript`, `p/golang`, `p/django` |
| `TRIVY_REQUIRE_MANIFEST` | `true` | Fail nếu repo không có manifest/lock file |

Không đặt được key trùng với biến nội bộ của pipeline (`SCAN_*`, `TOOL_*`, `APP_*`, `PATH`, …): generator sẽ báo lỗi.

### App không phải Python

Pipeline không phụ thuộc ngôn ngữ, chỉ cần chỉnh settings:

```yaml
  - name: web-frontend
    settings:
      SEMGREP_RULESETS: [p/javascript, p/typescript, p/react]
```

Trivy tự nhận các lock file `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `pom.xml`, `*.csproj`, …

## 2. Thêm một security tool

Xem contract đầy đủ trong [tools/README.md](../tools/README.md). Tóm tắt:

1. `cp -r tools/_template tools/<tool>`, rồi điền `tool.env` (image đã pin, `TOOL_FORMAT=sarif`, các file suppress) và `run.sh`.
2. Thêm `tools.<tool>` (`fail_on` / `warn_on`) vào `policies/security-gates.yaml`.
3. Bật tool cho app qua `extra_tools: [<tool>]`, hoặc thêm vào `defaults.tools` để áp dụng cho tất cả.
4. Chạy `python tasks.py generate && python tasks.py check && python tasks.py test` → tạo PR.

Nếu tool xuất **SARIF**, gate tự hiểu mà **không cần viết thêm code**. Chỉ khi tool không có SARIF mới cần viết parser riêng trong `scripts/security_gate.py` (thêm vào `PARSERS` và `FORMATS`).

`tools/checkov/` là một ví dụ hoàn chỉnh của plugin SARIF.

## 3. Vận hành khi có nhiều repo

- **Parallel jobs:** mỗi lần scan dùng 1 parallel job trong khoảng vài phút. Với N repo, giờ cao điểm có thể phải xếp hàng. Có thể mua thêm parallel jobs hoặc dùng self-hosted pool (đặt `pool` trong `defaults`).
- **Lịch full scan** được rải theo phút (`H` trong `full_scan_cron`) để 50 app không chạy cùng một lúc.
- **Nâng version tool:** sửa `tools/<tool>/tool.env` → PR → `selftest`. Thay đổi áp dụng cho mọi app ngay sau khi merge. Nên thử trước với một app ở chế độ audit.
- **Thay đổi policy chung:** ảnh hưởng tất cả app ngay lập tức. Với thay đổi chặt hơn, nên báo trước cho các team hoặc dùng `policies/repos/<app>.yaml` để rollout dần.
- **Dashboard:** mỗi run publish `gate-result.json` (JSON chuẩn hoá). Có thể gom các file này để báo cáo xu hướng theo app hoặc theo tool.
