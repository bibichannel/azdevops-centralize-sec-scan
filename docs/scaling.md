# Mở rộng: thêm app, thêm tool, vận hành nhiều repo

## 1. Thêm một app

Ví dụ: onboard `dev-05`, repo trên Azure tên `orders-api`, ở project `Shop`, có Terraform, chạy bằng container.

**Bước 1 — `apps/registry.yaml`:**

```yaml
apps:
  - name: dev-05
    repository: orders-api     # bỏ qua nếu tên repo == name
    project: Shop              # bỏ qua nếu dùng defaults.project
    extra_tools: [checkov]
    image:
      required: true           # pipeline của app phải publish image
    settings:
      SEMGREP_RULESETS: [p/python, p/flask]
```

Team chưa có pipeline riêng? Thêm `pipeline: managed` (và `ci_branches`): Security chạy push scan thay họ cho tới khi họ chuyển sang envelope.

**Bước 2 — sinh file và kiểm tra:**

```bash
python tasks.py generate   # apps/dev-05/security-pr.yml, security-full.yml, app-pipeline.yml
python tasks.py check
```

**Bước 3 — (tuỳ chọn) rollout mềm:** `policies/repos/dev-05.yaml` với `enforcement: {pr: audit, ci: audit}` trong 1–2 tuần để team dọn backlog.

**Bước 4 — PR vào cisd-security** → `selftest` → 2 reviewer → merge. Registry và policy có hiệu lực ngay (đọc từ `main`).

**Bước 5 — onboard trên Azure DevOps:**

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <nhóm security>          # xem trước
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <nhóm security> --apply
```

**Bước 6 — team app** commit `apps/dev-05/app-pipeline.yml` thành `azure-pipelines.yml`, thay phần build/deploy, tạo pipeline, bấm Permit ([for-app-teams.md](for-app-teams.md)).

**Bước 7 —** Required template check trên environment / service connection của app ([required-template-check.md](required-template-check.md)), thêm project `Shop` vào `policies/compliance.yaml` nếu chưa có.

Compliance audit hôm sau sẽ xác nhận mọi bước, hoặc liệt kê bước còn thiếu.

> Script onboarding / audit / checks được viết theo tài liệu `az devops` và REST API nhưng **chưa chạy với organization thật**. Luôn chạy chế độ xem trước, rồi kiểm tra lại trong UI sau lần đầu.

### Repo mới mà không ai báo

Compliance audit liệt kê mọi repo trong các project của `policies/compliance.yaml` chưa có trong registry (`unregistered`, mức error). Onboard nó, hoặc thêm vào `ignore_repos` kèm lý do.

### Bỏ một app

1. Xoá entry trong registry, `python tasks.py generate`.
2. Xoá `policies/repos/<app>.yaml`, `policies/exceptions/<app>.yaml` và file mồ côi trong `apps/<app>/` (`python tasks.py check` liệt kê).
3. Trên Azure: xoá pipeline `sec-<app>-*` và branch policy. Nếu repo vẫn tồn tại, thêm nó vào `ignore_repos`.

## 2. Cấu hình theo app

| Muốn khác nhau theo app | Đặt ở đâu | Hiệu lực |
|---|---|---|
| Danh sách tool | `apps/registry.yaml` (`tools` thay thế, `extra_tools` thêm vào) | Lần chạy tiếp theo |
| Bắt buộc có image, image tools | `apps/registry.yaml` → `image` | Lần chạy tiếp theo |
| Settings của scanner | `apps/registry.yaml` → `settings` | Lần chạy tiếp theo |
| Ngưỡng fail/warn, enforce/audit | `policies/repos/<app>.yaml` | Lần chạy tiếp theo |
| Exception | `policies/exceptions/<app>.yaml` | Lần chạy tiếp theo |
| Sự cố: hạ xuống audit / tắt tool | `policies/switches.yaml` | Lần chạy tiếp theo |
| Project, tên repo, default branch, `pipeline`, `ci_branches`, pool / timeout / lịch của pipeline security | `apps/registry.yaml` | Sau `generate` + onboard lại (nếu đổi project / pipeline) |

Settings hợp lệ = setting chung + `TOOL_SETTINGS` của các plugin. Key khác bị generator từ chối (bắt lỗi chính tả).

| Key | Mặc định | Ý nghĩa |
|---|---|---|
| `DIFF_AWARE` | `true` | PR và nhánh feature chỉ báo lỗi mới (tool hỗ trợ diff-aware, như Semgrep) |
| `ALLOW_INLINE_SUPPRESSIONS` | `false` | Có chấp nhận `gitleaks:allow` / `nosemgrep` hay không |
| `SBOM` | `true` | Sinh SBOM CycloneDX |
| `SEMGREP_RULESETS` | `[p/python]` | Rulesets, ví dụ `p/javascript`, `p/golang`, `p/django` |
| `TRIVY_REQUIRE_MANIFEST` | `true` | Fail nếu repo không có manifest/lock file |
| `TRIVY_IMAGE_SCANNERS` | `vuln,secret` | Scanner của trivy-image |
| `TRIVY_CACHE_DIR` | thư mục tạm của agent | Cache DB của Trivy |

App không phải Python chỉ cần đổi settings (`SEMGREP_RULESETS: [p/javascript, p/typescript]`); Trivy tự nhận `package-lock.json`, `go.mod`, `pom.xml`, `*.csproj`, …

## 3. Thêm một security tool

Contract đầy đủ: [tools/README.md](../tools/README.md).

1. `cp -r tools/_template tools/<tool>`, điền `tool.env` (image đã pin, `TOOL_FORMAT=sarif`, `TOOL_TARGET`, `TOOL_SUPPRESSION_FILES`, `TOOL_SETTINGS`) và `run.sh`.
2. Thêm `tools.<tool>` (`fail_on` / `warn_on`) vào `policies/security-gates.yaml`.
3. `python tasks.py generate` (thêm step vào `modules/generated/`), `check`, `test` → PR.
4. Phát hành envelope mới ([releasing.md](releasing.md)): step của tool nằm trong template, nên app chỉ chạy được tool mới sau khi chuyển sang tag mới.
5. Bật tool cho các app **đã dùng tag mới** qua `extra_tools`. Bật cho app còn dùng tag cũ thì job của họ fail với `unknown tool` (fail closed).

Nên rollout tool mới với switch `audit` cho tool đó vài ngày, hoặc `warn_on` trước rồi mới chuyển sang `fail_on`.

## 4. Vận hành khi có nhiều repo

- **Parallel jobs:** mỗi pipeline của app thêm 1–2 job bảo mật (source, image) vài phút mỗi job. Với N repo, giờ cao điểm có thể phải xếp hàng. Mua thêm parallel jobs hoặc dùng self-hosted pool.
- **Lịch full scan** được rải theo phút (`H` trong `full_scan_cron`).
- **Nâng version tool:** sửa `tools/<tool>/tool.env` → PR → release mới. Thử với một app trước; nếu sau khi phát hành có false positive hàng loạt, dùng kill switch thay vì gỡ tool.
- **Thay đổi policy chung** áp dụng cho mọi app ở lần chạy tiếp theo. Với thay đổi chặt hơn, báo trước cho các team hoặc rollout qua `policies/repos/<app>.yaml`.
- **Telemetry:** mỗi run publish `metrics.json` (thời gian từng tool, quyết định, switch, version envelope); compliance audit tổng hợp kết quả và thời gian stage bảo mật của lần chạy gần nhất mỗi app (`compliance-report.json → telemetry`). Gom hai nguồn này để theo dõi xu hướng.
