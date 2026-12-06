# Quick start: dựng môi trường test bằng một lệnh

`scripts/quickstart_azure.py` dựng toàn bộ mô hình trên một organization Azure DevOps để test: repo, code, tag, pipeline, quyền, branch policy, PR thử nghiệm, và chạy lần đầu. Script chạy được trên **macOS, Windows, Ubuntu**, chỉ cần **Python ≥ 3.9 + PyYAML**. Không cần `git` hay `az`, vì mọi thứ đi qua REST API bằng PAT.

> Dành cho **organization test**. Nội dung repo security bị thay bằng repo này, cấu hình lại cho các app trong file config.

## 1. Chuẩn bị

1. Python + PyYAML: `pip install -r scripts/requirements.txt` (Windows: `py -m pip install --user -r scripts/requirements.txt`).
2. Tạo **PAT** (User settings → Personal access tokens) cho organization test, hạn ngắn. Đơn giản nhất là chọn **Full access**. Tối thiểu cần: Code (Read, write & manage), Build (Read & execute), Project and Team (Read, write & manage), Identity (Read), Security (Manage), Environment (Read & manage).
3. **Microsoft-hosted agents:** organization mới tạo chưa có parallel job miễn phí. Nếu pipeline báo *No hosted parallelism has been purchased or granted*, hãy gửi form xin free grant (https://aka.ms/azpipelines-parallelism-request, thường mất 2–3 ngày làm việc) hoặc dùng self-hosted agent.
4. Kiểm tra `quickstart/azure-demo.yaml`. File đã điền sẵn 3 repo của bạn:

```yaml
security_repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/security-centralization
envelope_tag: v2
apps:
  - name: app-01
    repo: https://trunglk150901@dev.azure.com/trunglk150901/commercial-web-app/_git/app-01
    image: true            # có build image → có stage image + deploy demo
  - name: app-02
    repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/app-02
    image: false
```

**DefectDojo (tuỳ chọn):** bỏ comment khối `defectdojo:` trong file config và điền URL. Script hỏi API key (hoặc đọc `DEFECTDOJO_API_KEY`), tạo variable group `cisd-defectdojo` chứa key ở dạng secret trong mọi project, và bật tích hợp trong registry. Xem [defectdojo.md](defectdojo.md).

**Self-hosted agent:** khối `agent:` trong file config (pool `ubuntu`, agent `ubuntu-01`). Xoá khối này để dùng Microsoft-hosted. Agent cần Docker, git, `python3` + `python3-venv`, `shellcheck`: xem [self-hosted-agents.md](self-hosted-agents.md). Với self-hosted, bạn không cần xin free grant ở mục 1.3.

## 2. Chạy

```bash
# macOS / Ubuntu
export AZURE_DEVOPS_EXT_PAT=<PAT>                      # hoặc để script hỏi (nhập ẩn)
python3 scripts/quickstart_azure.py                    # XEM TRƯỚC: chỉ đọc, in ra những gì sẽ làm
python3 scripts/quickstart_azure.py --apply            # thực hiện
```

```powershell
# Windows PowerShell
$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"
py scripts\quickstart_azure.py
py scripts\quickstart_azure.py --apply
```

Script **idempotent**: lỗi giữa chừng thì sửa rồi chạy lại, những gì đã có sẽ được giữ nguyên (`=`), chỉ phần còn thiếu được tạo (`+`). Sửa code trong repo này rồi chạy lại cũng chỉ push phần thay đổi, đồng thời dời tag `v2` sang commit mới.

## 3. Script làm gì

| Bước | Kết quả |
|---|---|
| 1. Project, repo | Tạo `commercial-web-app`, `app-01`, `app-02`… nếu chưa có |
| 2. Repo security | Push repo này lên `main` (registry và compliance được viết lại cho `app-01`, `app-02`; file generated được sinh lại), tag `v2` |
| 3. Repo app | Push app mẫu sạch (`examples/quickstart-app`) + `azure-pipelines.yml` extends envelope. `app-01` có Dockerfile, build image, `save-image` và stage deploy demo |
| 4. Pipeline | `sec-app-01-pr` (project `commercial-web-app`), `sec-app-02-pr`, `sec-*-full`, `cisd-security-selftest`, `cisd-security-compliance` (project `security-centralization`), pipeline `app-01`, `app-02` |
| 5. Quyền | Build service của mỗi project được **Read** repo bên kia (cross-project); pipeline được authorize dùng repo, nên không cần bấm *Permit* |
| 6. Branch policy | `main` của mỗi app: Build Validation **Required** `sec-<app>-pr` + required reviewer (chính bạn) trên `/azure-pipelines.yml` |
| 7. PR thử | Nhánh `test/security-gate` chứa code cố tình có lỗi (`examples/dev-01-smoke` + một token GitHub **giả**), mỗi app một PR |
| 8. Chạy | Queue `app-01`, `app-02`, `sec-*-full`, `selftest` |

Cuối output là các link tới pipeline và PR. Project/repo mà script **tạo mới** được ghi vào `quickstart/.quickstart-state.json` để lệnh dọn dẹp biết được phép xoá gì.

## 4. Kết quả mong đợi

| Ở đâu | Mong đợi |
|---|---|
| PR thử của `app-01`, `app-02` | Policy *Security gate* **fail** (secret, Semgrep ERROR, PyYAML 5.3 CRITICAL), nút Complete bị khoá. **Không merge.** |
| Run `app-01` trên `main` | `Security - source` pass → `Build and test` → `Security - image` (Trivy image + SBOM) → `Deploy (demo)` |
| Run `app-02` | `Security - source` pass → build → `Security - image`: "no image to scan" |
| `sec-*-full` | Pass (code sạch, quét toàn bộ lịch sử) |
| `cisd-security-selftest` | Pass |

Thử thêm:
- Sửa `azure-pipelines.yml` của app qua PR: required reviewer xuất hiện.
- Đặt `condition: always()` cho stage build rồi push code lỗi lên `main` qua PR: build vẫn không chạy.
- Chạy `cisd-security-compliance` sau khi tạo secret variable `COMPLIANCE_PAT` (PAT chỉ đọc) cho pipeline đó. Thiếu biến này, audit chạy bằng job token và báo `repository ... not found` cho mọi app ([compliance.md](compliance.md#cài-đặt)).
- Required template check trên environment `app-01-dev` (được tạo ở lần deploy đầu tiên): [required-template-check.md](required-template-check.md).

## 5. Dọn dẹp

```bash
python3 scripts/quickstart_azure.py --destroy            # XEM TRƯỚC: liệt kê những gì sẽ xoá
python3 scripts/quickstart_azure.py --destroy --apply    # xoá (hỏi gõ lại tên organization để xác nhận)
```

| Luôn xoá | Cách nhận biết |
|---|---|
| PR thử nghiệm và PR cập nhật | Nhánh nguồn `test/security-gate`, `quickstart/update` (abandon) |
| Branch policy | *Security gate* trỏ tới `sec-<app>-pr`, required reviewer trên `/azure-pipelines.yml` với message của script |
| Pipeline (kèm các run) | Đúng tên script tạo. Pipeline trùng tên nhưng khác repo / file YAML / folder thì **giữ lại** và báo |
| Nhánh `test/security-gate`, `quickstart/update`, tag `v2` | |
| Environment `<app>-dev` | Chỉ environment do pipeline demo tạo |
| Quyền cross-project | Chỉ xoá khi quyền đúng bằng những gì script đã cấp; nếu có ai cấp thêm thì giữ và báo |

**Project và repo** chỉ bị xoá nếu **chính script tạo ra** (ghi lại trong `quickstart/.quickstart-state.json`). Project/repo đã có sẵn trước khi chạy script thì được giữ, kèm file đã push. Muốn xoá cả chúng:

```bash
python3 scripts/quickstart_azure.py --destroy --apply --delete-repos       # xoá cả repo có sẵn
python3 scripts/quickstart_azure.py --destroy --apply --delete-projects    # xoá cả project có sẵn
```

Repo bị xoá vào recycle bin (khôi phục được trong 30 ngày), project khôi phục được trong 28 ngày (Organization settings → Overview → Recently deleted projects). Chạy `--destroy` nhiều lần không sao: lần sau sẽ báo *Nothing to delete*.

## 6. Nếu có lỗi

| Thông báo | Cách xử lý |
|---|---|
| `HTTP 401` / `not authenticated` | PAT sai organization, hết hạn, hoặc thiếu scope |
| `HTTP 403` khi tạo project | Bạn cần là Project Collection Administrator, hoặc tự tạo project rồi chạy lại |
| `! granting ... failed`, hoặc pipeline báo `TF401019: The Git repository ... does not exist or you do not have permissions` | Identity chạy job chưa thấy được project bên kia. Cấp tay: project **chứa repo** → Project settings → Permissions → **Readers** → Members → thêm `<project chứa pipeline> Build Service (<org>)`. Nếu *Limit job authorization scope to current project* đang **tắt** (Project settings → Pipelines → Settings), identity là `Project Collection Build Service (<org>)` |
| `! authorizing ... failed` | Bấm **View → Permit** ở lần chạy đầu của pipeline |
| Run bị kẹt *No hosted parallelism* | Xem mục 1.3 |
| `Security - image` fail trên `main` của app-01 | Base image `python:3.12-slim` vừa có CVE CRITICAL đã có bản vá. Đó là gate đang hoạt động đúng; build lại sau khi image được cập nhật, hoặc thêm exception có hạn |

> Script viết theo REST API có tài liệu (api-version 7.1) và đã được kiểm tra với một bản giả lập Azure DevOps (`tests/test_quickstart.py`), nhưng **chưa chạy với organization thật**. Nếu một bước báo lỗi, gửi mình toàn bộ output.
