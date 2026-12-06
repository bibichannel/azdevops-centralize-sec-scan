# Mở rộng: thêm app, thêm công cụ scan, vận hành nhiều repo

Trang này dành cho team Security khi hệ thống đã chạy và cần quản lý thêm app hoặc thêm công cụ.

## 1. Thêm một app

Ví dụ: đăng ký app `dev-05`. Repo trên Azure tên `orders-api`, nằm ở project `Shop`, có code Terraform và chạy bằng container.

Bước 1: khai báo app trong `apps/registry.yaml`.

```yaml
apps:
  - name: dev-05
    repository: orders-api     # bỏ dòng này nếu tên repo giống name
    project: Shop              # bỏ dòng này nếu dùng project mặc định (defaults.project)
    extra_tools: [checkov]     # thêm Checkov vì repo có Terraform
    image:
      required: true           # pipeline của app phải publish image
    settings:
      SEMGREP_RULESETS: [p/python, p/flask]
```

Nếu team chưa có pipeline riêng, thêm `pipeline: managed` và `ci_branches`. Khi đó team Security chạy scan thay họ mỗi lần push, cho tới khi team chuyển sang dùng envelope.

Bước 2: sinh file và kiểm tra.

```bash
python tasks.py generate   # sinh apps/dev-05/security-pr.yml, security-full.yml, app-pipeline.yml
python tasks.py check
```

Bước 3 (tuỳ chọn): áp dụng nhẹ nhàng. Tạo file `policies/repos/dev-05.yaml` với `enforcement: {pr: audit, ci: audit}`. Trong 1 tới 2 tuần, team thấy lỗi nhưng chưa bị chặn, để họ có thời gian dọn lỗi cũ.

Bước 4: tạo PR vào cicd-security. PR phải qua `selftest` và được 2 người duyệt. Sau khi gộp, registry và policy có hiệu lực ngay, vì chúng được đọc từ `main`.

Bước 5: đăng ký trên Azure DevOps.

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <nhóm security>          # xem trước
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <nhóm security> --apply
```

Bước 6: team app lưu `apps/dev-05/app-pipeline.yml` thành `azure-pipelines.yml`, thay phần build và deploy, tạo pipeline và bấm Permit ([for-app-teams.md](for-app-teams.md)).

Bước 7: gắn Required template check lên environment và service connection của app ([required-template-check.md](required-template-check.md)). Nếu project `Shop` chưa có trong `policies/compliance.yaml`, thêm vào.

Ngày hôm sau, compliance audit sẽ xác nhận mọi bước đã xong, hoặc liệt kê bước còn thiếu.

> Các script đăng ký app, audit và gắn check được viết theo tài liệu của `az devops` và REST API, nhưng **chưa chạy với organization thật**. Luôn chạy xem trước, rồi kiểm tra lại trên giao diện sau lần chạy đầu.

### Repo mới mà không ai báo

Compliance audit liệt kê mọi repo nằm trong các project của `policies/compliance.yaml` mà chưa có trong registry. Lỗi này tên là `unregistered`, mức error. Bạn đăng ký repo đó, hoặc thêm nó vào `ignore_repos` kèm lý do.

### Bỏ một app

1. Xoá app khỏi registry, rồi chạy `python tasks.py generate`.
2. Xoá `policies/repos/<app>.yaml`, `policies/exceptions/<app>.yaml` và các file còn sót trong `apps/<app>/`. Lệnh `python tasks.py check` sẽ liệt kê những file này.
3. Trên Azure DevOps, xoá các pipeline `sec-<app>-*` và branch policy. Nếu repo vẫn còn, thêm nó vào `ignore_repos`.

## 2. Thiết lập riêng cho từng app

Bảng dưới cho biết muốn đổi gì cho một app thì sửa ở đâu, và khi nào thay đổi có hiệu lực.

| Muốn đổi | Sửa ở đâu | Có hiệu lực khi nào |
|---|---|---|
| Danh sách công cụ scan | `apps/registry.yaml` (`tools` thay toàn bộ danh sách, `extra_tools` thêm vào danh sách mặc định) | Lần chạy tiếp theo |
| Có bắt buộc image không, công cụ scan image | `apps/registry.yaml`, khối `image` | Lần chạy tiếp theo |
| Thiết lập của công cụ scan | `apps/registry.yaml`, khối `settings` | Lần chạy tiếp theo |
| Mức chặn, mức cảnh báo, chế độ enforce hay audit | `policies/repos/<app>.yaml` | Lần chạy tiếp theo |
| Exception | `policies/exceptions/<app>.yaml` | Lần chạy tiếp theo |
| Khi có sự cố: chuyển sang audit hoặc tắt một công cụ | `policies/switches.yaml` | Lần chạy tiếp theo |
| Project, tên repo, nhánh mặc định, `pipeline`, `ci_branches`, pool, timeout, lịch chạy của pipeline security | `apps/registry.yaml` | Sau khi chạy `generate`. Nếu đổi project hoặc `pipeline` thì phải đăng ký lại |

Các thiết lập hợp lệ gồm thiết lập chung và các thiết lập mà mỗi công cụ khai báo trong `TOOL_SETTINGS`. Tên thiết lập khác sẽ bị từ chối, để bắt lỗi gõ sai.

| Thiết lập | Mặc định | Ý nghĩa |
|---|---|---|
| `DIFF_AWARE` | `true` | Với PR và nhánh tính năng, chỉ báo lỗi mới so với `main`. Áp dụng cho công cụ hỗ trợ, như Semgrep |
| `ALLOW_INLINE_SUPPRESSIONS` | `false` | Có chấp nhận comment `gitleaks:allow` và `nosemgrep` trong code hay không |
| `SBOM` | `true` | Có sinh SBOM hay không |
| `SEMGREP_RULESETS` | `[p/python]` | Bộ luật của Semgrep, ví dụ `p/javascript`, `p/golang`, `p/django` |
| `TRIVY_REQUIRE_MANIFEST` | `true` | Fail nếu repo không có file khai báo thư viện hoặc file lock |
| `TRIVY_IMAGE_SCANNERS` | `vuln,secret` | Trivy image tìm những gì: lỗ hổng, secret |
| `TRIVY_CACHE_DIR` | Thư mục tạm của agent | Nơi Trivy lưu cơ sở dữ liệu lỗ hổng |

Với app không viết bằng Python, chỉ cần đổi bộ luật của Semgrep, ví dụ `SEMGREP_RULESETS: [p/javascript, p/typescript]`. Trivy tự nhận ra các file như `package-lock.json`, `go.mod`, `pom.xml`, `*.csproj`.

## 3. Thêm một công cụ scan

Mô tả đầy đủ về cách viết một công cụ có trong [tools/README.md](../tools/README.md). Các bước chính:

1. Chạy `cp -r tools/_template tools/<tool>`. Điền file `tool.env` (image đã cố định phiên bản, `TOOL_FORMAT=sarif`, `TOOL_TARGET`, `TOOL_SUPPRESSION_FILES`, `TOOL_SETTINGS`) và file `run.sh`.
2. Thêm mục `tools.<tool>` với `fail_on` và `warn_on` vào `policies/security-gates.yaml`.
3. Chạy `python tasks.py generate` (thêm step cho công cụ vào `modules/generated/`), rồi `check` và `test`. Sau đó tạo PR.
4. Phát hành envelope mới ([releasing.md](releasing.md)). Step của công cụ nằm trong template, nên app chỉ chạy được công cụ mới sau khi chuyển sang tag mới.
5. Bật công cụ qua `extra_tools`, chỉ cho các app đã dùng tag mới. Nếu bật cho app còn dùng tag cũ, job của họ sẽ fail với lỗi `unknown tool`.

Khi mới đưa công cụ vào, nên chạy nó ở chế độ nhẹ trong vài ngày: dùng một kill switch `audit` cho công cụ đó, hoặc chỉ đặt `warn_on` rồi mới chuyển sang `fail_on`.

## 4. Vận hành khi có nhiều repo

- Parallel job: mỗi pipeline của app có thêm 1 tới 2 job bảo mật (scan code, scan image), mỗi job vài phút. Khi có nhiều repo, giờ cao điểm có thể phải xếp hàng. Có thể mua thêm parallel job hoặc dùng máy agent riêng.
- Lịch full scan: các app được rải ra các phút khác nhau (ký tự `H` trong `full_scan_cron`), để không chạy cùng lúc.
- Nâng phiên bản công cụ: sửa `tools/<tool>/tool.env`, tạo PR, rồi phát hành bản mới. Thử với một app trước. Nếu sau khi phát hành có báo sai hàng loạt, dùng kill switch thay vì gỡ công cụ.
- Đổi policy chung: thay đổi áp dụng cho mọi app ngay lần chạy sau. Nếu policy chặt hơn trước, hãy báo trước cho các team, hoặc áp dụng dần qua `policies/repos/<app>.yaml`.
- Thống kê: mỗi lần chạy lưu file `metrics.json` (thời gian từng công cụ, quyết định của gate, switch đang dùng, phiên bản envelope). Compliance audit tổng hợp kết quả và thời gian của stage bảo mật trong lần chạy gần nhất của mỗi app (`compliance-report.json`, phần `telemetry`). Gom hai nguồn này để theo dõi xu hướng theo thời gian.
