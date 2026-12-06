# Security gate: khi nào chặn, exception, kill switch và chống lách

Gate là bước cuối của mỗi stage bảo mật. Nó đọc kết quả của mọi công cụ scan rồi quyết định pipeline được đi tiếp hay phải dừng. Trang này giải thích gate quyết định dựa trên gì, cách xin bỏ qua một lỗi, cách tạm nới gate khi có sự cố, và cách project chống lại các mẹo lách scan.

## 1. Một thang mức độ chung

Mỗi công cụ scan đánh giá mức nghiêm trọng (severity) theo cách riêng. Để so sánh được, gate đổi tất cả về một thang chung, từ cao xuống thấp: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNKNOWN`.

| Công cụ | Mức gốc của công cụ | Gate đổi thành |
|---|---|---|
| Gitleaks | Không có mức | Mọi secret đều là `CRITICAL` |
| Semgrep | `ERROR`, `WARNING`, `INFO` | `HIGH`, `MEDIUM`, `LOW`. Nếu rule đã ghi sẵn `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` thì giữ nguyên |
| Trivy | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` | Giữ nguyên |

Các công cụ xuất kết quả theo chuẩn SARIF (ví dụ Checkov) có thể kèm điểm CVSS trong trường `security-severity`. Gate đổi điểm này như sau: từ 9 trở lên là CRITICAL, từ 7 là HIGH, từ 4 là MEDIUM, trên 0 là LOW. Nếu không có điểm, gate dùng trường `level`: `error` là HIGH, `warning` là MEDIUM, `note` là LOW.

Mỗi công cụ đang chạy phải có một mục trong `policies/security-gates.yaml`. Nếu thiếu, gate fail để an toàn. Mỗi mục có các trường sau:

- `fail_on`: các mức sẽ chặn pipeline. Với PR, các mức này chặn việc gộp code.
- `warn_on`: các mức chỉ hiện thành cảnh báo, không chặn.
- Các mức không nằm trong hai danh sách trên chỉ được ghi vào report.
- Riêng Trivy có thêm `unfixed_is_warning: true`. Lỗ hổng chưa có bản vá chỉ là cảnh báo, vì developer không thể sửa bằng cách nâng phiên bản thư viện.

Có thể đặt mức chặn riêng cho từng app trong `policies/repos/<app>.yaml`. Policy, exception và kill switch đều được đọc từ nhánh `main` của cicd-security ở mỗi lần chạy, nên thay đổi có hiệu lực ngay lần chạy sau.

## 2. Hai chế độ: enforce và audit

```yaml
enforcement:
  pr: enforce
  ci: enforce
  full: enforce
```

Ở chế độ `enforce`, lỗi làm pipeline fail. Ở chế độ `audit`, lỗi chỉ hiện thành cảnh báo. Khi mới áp dụng cho một app, có thể đặt `pr: audit` trong 1 tới 2 tuần. Trong thời gian đó developer vẫn thấy lỗi để sửa dần, nhưng chưa bị chặn. Sau đó chuyển sang `enforce`.

Lưu ý: nếu chính công cụ scan bị lỗi (thiếu report, công cụ bị crash), gate luôn fail, kể cả ở chế độ audit.

## 3. Mỗi chế độ scan những gì

Pipeline có ba chế độ chạy. `pr` chạy cho pull request. `ci` chạy khi có push lên một nhánh. `full` chạy định kỳ, mỗi tuần một lần. Mỗi chế độ scan một phạm vi khác nhau:

| Chế độ | Secret (Gitleaks) | Lỗi trong code (Semgrep) | Thư viện (Trivy) |
|---|---|---|---|
| `pr` | Chỉ các commit mới trong PR, tức từ điểm tách khỏi `main` tới commit gộp thử | Chỉ lỗi mới so với `main` | Mọi file khai báo thư viện hiện có |
| `ci` trên nhánh `dev` | Các commit trên `dev` chưa có trong `main` | Chỉ lỗi mới so với `main` | Toàn bộ |
| `ci` trên nhánh `main` | Các commit vừa được gộp | Toàn bộ code | Toàn bộ |
| `full` | Toàn bộ lịch sử git | Toàn bộ code | Toàn bộ |

"Chỉ lỗi mới" nghĩa là lỗi đã có sẵn trên `main` không chặn PR. Nhờ vậy một developer không bị chặn vì lỗi do người khác để lại. Muốn tắt hành vi này cho một app, đặt `DIFF_AWARE: false` trong thiết lập của app ở `apps/registry.yaml`. Khi đó mọi lỗi SAST trong code đều chặn PR, kể cả lỗi cũ.

Trivy luôn kiểm tra toàn bộ thư viện. Nếu `main` đang dùng một thư viện có lỗ hổng CRITICAL, mọi PR đều bị chặn cho tới khi thư viện được nâng cấp hoặc có exception. Đây là hành vi cố ý: lỗ hổng trong thư viện cần được xử lý ngay, bất kể ai đưa nó vào.

## 4. Xin exception cho một lỗi

Exception cho phép bỏ qua một lỗi cụ thể. Dùng khi lỗi là báo sai, hoặc là rủi ro đã được chấp nhận. Quy trình như sau:

1. Developer mở lần chạy bị lỗi, tải artifact `security-reports-N` và mở file `gate-result.json`. Tìm lỗi cần xin exception và ghi lại trường `fingerprints` hoặc `rule_id`.
2. Developer tạo ticket nêu lý do: báo sai, rủi ro đã được chấp nhận, hoặc kế hoạch sửa.
3. Team Security tạo PR vào cicd-security. Exception cho riêng một app đặt ở `policies/exceptions/<app>.yaml`, nó chỉ áp dụng cho app đó. Exception chung cho nhiều app đặt ở `policies/exceptions.yaml`. Ví dụ:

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

4. Pipeline `selftest` kiểm tra exception trước khi cho gộp:
   - Có đủ các trường bắt buộc.
   - Thời hạn không quá `max_validity_days` (mặc định 90 ngày).
   - Exception cho Gitleaks phải dùng `fingerprint`.
5. Sau khi gộp vào `main`, chạy lại kiểm tra của PR (bấm **Re-queue**) hoặc chạy lại pipeline của app. Exception có hiệu lực ngay, kể cả với app đang dùng envelope theo tag cũ, vì thiết lập luôn được đọc từ `main` (xem [releasing.md](releasing.md)). Lỗi đó sẽ hiện ở mục *Suppressed by approved exception*.
6. Khi hết hạn, exception tự mất tác dụng và được liệt kê ở mục *Expired exceptions* trong summary.

Cách exception khớp với lỗi: trường `tool` là bắt buộc. Các trường còn lại là tuỳ chọn: `id` (mã rule hoặc mã CVE), `fingerprint`, `path` (đường dẫn file, dùng được ký tự đại diện), `package`, `repos`. Mọi trường được khai báo phải cùng khớp thì exception mới áp dụng.

Fingerprint của Gitleaks có hai dạng:

- `commit:file:rule:line`
- `file:rule:line`

Nên dùng dạng thứ hai nếu team gộp PR theo kiểu squash. Squash tạo commit mới, nên mã commit trong dạng thứ nhất sẽ không còn khớp.

Với secret thật, exception không phải cách xử lý. Phải thu hồi hoặc đổi secret đó ngay, xoá nó khỏi code, và nếu cần thì xoá khỏi lịch sử git. Exception chỉ dành cho báo sai, ví dụ một token giả trong file test.

## 5. Kill switch

Exception dùng cho từng lỗi cụ thể. Kill switch dùng khi có sự cố ảnh hưởng nhiều app. Ví dụ:

- Một công cụ scan vừa nâng phiên bản và báo sai hàng loạt.
- Image của công cụ scan bị hỏng, không chạy được.
- Một rule chặn cả app đúng lúc cần đưa bản sửa lỗi khẩn ra production.

Kill switch khai báo trong `policies/switches.yaml`. Mỗi switch phải có người duyệt và hạn tối đa 30 ngày. Switch có hiệu lực ngay lần chạy sau khi gộp vào `main`.

Có hai hành động. `audit` biến lỗi thành cảnh báo. `off` bỏ qua lỗi hoặc không chạy công cụ:

| Phạm vi | `action: audit` | `action: off` |
|---|---|---|
| Một rule của một công cụ (`tool` + `rule`) | Lỗi của rule đó chỉ là cảnh báo | Lỗi của rule đó bị bỏ qua |
| Một công cụ (`tool`) | Lỗi của công cụ chỉ là cảnh báo | Công cụ không chạy. Dùng khi image của công cụ bị hỏng |
| Một app (`app`) | Cả app chạy ở chế độ audit | Không cho phép. Phải chỉ rõ công cụ |
| Một app và một công cụ (`app` + `tool`, có thể thêm `rule`) | Như các dòng trên, nhưng chỉ cho một app | Như các dòng trên, nhưng chỉ cho một app |

```yaml
switches:
  - tool: semgrep
    rule: python.lang.security.audit.dangerous-subprocess-use
    action: off          # YAML hiểu `off` không có ngoặc là false, gate vẫn đọc đúng
    reason: "Semgrep 1.168 báo sai mọi lệnh subprocess (INC-1234)"
    approved_by: security-lead@example.com
    expires: 2026-12-20
```

Một số điểm cần nhớ:

- Switch không tắt được hành vi "lỗi thì chặn". Nếu công cụ scan bị lỗi, gate vẫn fail. Khi image của công cụ hỏng, dùng `action: off` cho công cụ đó để nó không chạy nữa.
- Mọi switch đang có hiệu lực đều hiện trong summary của gate (mục *Kill switches in effect*), trong `metrics.json` và trong compliance audit. Switch hết hạn tự mất tác dụng, và audit nhắc xoá nó khỏi file.
- `selftest` từ chối switch không có người duyệt, có hạn quá 30 ngày, ghi tên công cụ hoặc app không tồn tại, hoặc `off` cho cả một app.

## 6. Chống lách scan

Bảng dưới liệt kê các cách mà ai đó có thể thử để né bước scan, và cách project chặn từng cách.

| Cách thử lách | Cách project chặn |
|---|---|
| Thêm file `.gitleaksignore`, `.semgrepignore`, `.trivyignore` vào repo app | Trước khi scan, `prepare-target.sh` xoá các file ignore của mọi công cụ đang bật. Việc xoá chỉ làm trên máy agent, không đẩy ngược về repo. Gate ghi cảnh báo và liệt kê các file này trong summary |
| Comment `gitleaks:allow` hoặc `# nosemgrep` trong code | Bị bỏ qua. Team Security có thể cho phép lại bằng thiết lập `ALLOW_INLINE_SUPPRESSIONS: true` |
| Thêm file cấu hình riêng (`.gitleaks.toml`, `trivy.yaml`, `.checkov.yaml`) vào repo app | Pipeline luôn chỉ định file cấu hình trong `tools/<tool>/` của cicd-security. Các file cấu hình của repo app cũng bị xoá như file ignore |
| Xoá file khai báo thư viện để Trivy không thấy gì | Trivy fail nếu không tìm thấy file khai báo thư viện hoặc file lock (`TRIVY_REQUIRE_MANIFEST: true`) |
| Làm công cụ scan bị crash hoặc chạy quá giờ | Gate fail, vì thiếu report hoặc mã thoát khác 0 |
| Bỏ stage bảo mật khỏi pipeline của app | Envelope luôn tự thêm. Pipeline không dùng envelope sẽ bị Required template check chặn khi deploy, và compliance audit báo lỗi |
| Đặt `condition: always()` hoặc `dependsOn: []` cho stage build hay deploy | Envelope luôn thêm stage bảo mật vào `dependsOn`, và thêm điều kiện stage bảo mật phải pass |
| Đặt job deploy trong `buildStages` để deploy trước khi scan image | Envelope dừng pipeline ngay lúc dựng. Nếu job deploy bị giấu trong một template khác, compliance audit phát hiện khi đọc YAML đã dựng xong |
| Khai báo `appName` của một app khác đang ở chế độ audit | `resolve_app.py` so URL repo đang chạy với registry. Nếu không khớp thì fail |
| Đặt biến pipeline như `ALLOW_INLINE_SUPPRESSIONS=true`, `TRIVY_CACHE_DIR=<DB giả>`, `SEMGREP_RULESETS=...` | Mọi thiết lập của công cụ scan được nạp lại từ registry ngay trước khi scan, ghi đè giá trị do pipeline đặt |
| Đặt biến `BASH_ENV`, `LD_PRELOAD`, `PYTHONPATH`, `DOCKER_HOST`, `PIP_INDEX_URL`, `PATH` để chèn code lạ | Job bảo mật đặt các biến này về rỗng. `pip install --isolated` bỏ qua các biến `PIP_*`. `common.sh` bỏ khỏi `PATH` mọi thư mục nằm trong code của app |
| Trỏ `security` sang một repo giả có file `templates/envelope.yml` | Required template check kiểm tra đúng repo, ref và đường dẫn. Compliance audit kiểm tra tên repo |
| Dùng envelope bản cũ, hoặc trỏ thẳng vào một nhánh (`refs/heads/<nhánh>`) | Compliance audit (`allowed_envelope_refs`) và Required template check (ref) |
| Đổi trong giao diện để pipeline chạy một file YAML khác | Compliance audit thấy lần chạy gần nhất không có stage bảo mật. Nên khoá quyền *Edit build pipeline* |
| Sửa `azure-pipelines.yml` | Phải có team Security duyệt trên đường dẫn này. Audit liệt kê mọi commit sửa file |
| Deploy một image khác với image đã được scan | `save-image` ghi mã sha256. Nên deploy bằng chính file đã scan (`docker load`) |
| Trỏ Build Validation của một repo khác vào pipeline PR | `prepare-target.sh` so project và repo của PR với repo đang được checkout |
| Sửa YAML hoặc policy trong cicd-security | Branch policy, 2 người duyệt từ team Security, `selftest`, và quyền trên repo và pipeline (xem [setup-azure-devops.md](setup-azure-devops.md#6-bảo-vệ-chính-cicd-security)) |
| Đẩy thẳng code lên `main` của app | Branch policy trên `main` không cho phép |

Giới hạn thật sự: envelope chạy trong pipeline mà team app có quyền sửa. Vì vậy nó không chặn được một người cố ý phá mà lại có quyền quản trị project. Bảo vệ cuối cùng là các lớp mà team app không sửa được: PR gate của team Security, required reviewer, Required template check và compliance audit hằng ngày. Project Administrator của project app luôn xoá được branch policy, nên hãy giới hạn số người có quyền này và theo dõi Auditing log.

## 7. Đọc kết quả

Sau mỗi lần chạy, kết quả nằm ở các chỗ sau:

- Tab Extensions hoặc Summary của lần chạy: bảng *Security gate* liệt kê lỗi chặn, cảnh báo, lỗi được bỏ qua nhờ exception, exception đã hết hạn và các file ignore đã bị gỡ.
- Annotation: mỗi lỗi chặn hoặc cảnh báo hiện thành một dòng error hoặc warning trong log, kèm file và dòng.
- Artifact `security-reports-<stage>-<attempt>`, gồm:
  - Report gốc của từng công cụ.
  - `gate-result.json`: kết quả đã chuẩn hoá, có fingerprint của từng lỗi.
  - `scan-context.json`: đã scan commit nào, phạm vi nào.
  - `resolved.json`: công cụ và thiết lập đã dùng.
  - `metrics.json`: thời gian chạy từng công cụ, quyết định của gate, các switch đang dùng.
  - `sbom/*.cdx.json` và `security-summary.md`.
- Tab Scans (cần cài extension *SARIF SAST Scans Tab*): hiển thị artifact `CodeAnalysisLogs`, gồm kết quả SARIF của Semgrep và Trivy cho cả code lẫn image.
