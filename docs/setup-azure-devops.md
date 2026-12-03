# Cấu hình Azure DevOps từng bước

Giả định: cùng một Azure DevOps organization. dev-01 và sec-01 có thể nằm cùng project hoặc khác project.

## 1. Đưa sec-01 lên Azure Repos

```bash
git remote add origin https://dev.azure.com/<org>/<project>/_git/sec-01
git push -u origin main
```

Default branch của sec-01 **phải là `main`**. Khi một pipeline được trigger bởi repo khác (dev-01), Azure DevOps luôn đọc YAML từ **default branch** của sec-01. Vì vậy thay đổi trên feature branch của sec-01 sẽ không có hiệu lực cho đến khi được merge.

## 2. Khai báo app trong registry

Sửa `apps/registry.yaml`: đặt `defaults.project` và danh sách `apps`, rồi chạy:

```bash
python tasks.py generate   # sinh apps/<app>/security-{pr,ci,full}.yml
python tasks.py check
```

Commit cả các file được sinh ra. Không sửa tay các file trong `apps/<app>/`: mọi thay đổi phải đi qua `registry.yaml`.

## 3. Tạo pipeline

**Cách 1 — Dùng script** (cần `az` CLI và extension `azure-devops`):

```bash
python3 scripts/onboard_azure.py --org https://dev.azure.com/<org> --sec-project <project> --app dev-01            # preview
python3 scripts/onboard_azure.py --org https://dev.azure.com/<org> --sec-project <project> --app dev-01 --apply
```

Script tạo 3 pipeline và Build Validation policy (bao gồm cả bước 5 bên dưới).

**Cách 2 — Làm thủ công:** vào **Pipelines → New pipeline → Azure Repos Git → sec-01 → Existing Azure Pipelines YAML file** và tạo cho mỗi app:

| Tên pipeline | File |
|---|---|
| `sec-<app>-pr` | `/apps/<app>/security-pr.yml` |
| `sec-<app>-ci` | `/apps/<app>/security-ci.yml` |
| `sec-<app>-full` | `/apps/<app>/security-full.yml` |

Ngoài ra tạo một lần duy nhất `sec-01-selftest` từ `/pipelines/selftest.yml`, và nếu máy bạn không có Python thì tạo thêm `sec-01-generate` từ `/pipelines/generate.yml` (xem [windows.md](windows.md)). Nên đặt pipeline của mỗi app vào folder `\security\<app>`. Với mỗi pipeline, chọn **Save** (không chọn Run).

## 4. Quyền truy cập repo của app

1. **Build service có quyền đọc dev-01:** vào **Project settings → Repositories → dev-01 → Security**. Với identity `<Project> Build Service (<org>)`, đặt **Read = Allow**.
   - Nếu app nằm ở **project khác** với sec-01, xem mục 10. **Đừng** tắt *Limit job authorization scope* để giải quyết việc này.
2. **Cấp quyền cho pipeline dùng repository resource:** lần chạy đầu tiên của mỗi pipeline sẽ dừng ở trạng thái *"This pipeline needs permission to access a resource"*. Bấm **View → Permit**.
   - Nên chạy tay `sec-<app>-ci` một lần để làm bước này.
   - Riêng `sec-<app>-pr` sẽ báo lỗi khi chạy tay vì không phải PR. Hãy permit nó từ lần chạy đầu tiên do PR kích hoạt, hoặc vào **Project settings → Repositories → dev-01 → Security → Pipeline permissions** và thêm pipeline vào đó.
3. **Không cần tắt** setting *Protect access to repositories in YAML pipelines*. Pipeline khai báo dev-01 trong `resources` và dùng `checkout`, nên bước permit ở trên là đủ.

## 5. Branch policy trên dev-01/main (cơ chế chặn merge)

Vào **Repos → Branches → `main` (của dev-01) → … → Branch policies**:

- **Build Validation → +**
  - Build pipeline: `sec-<app>-pr`
  - Trigger: **Automatic**
  - Policy requirement: **Required**
  - Build expiration: **Immediately when main is updated**
  - Display name: `Security gate`
- Nên bật thêm:
  - **Require a minimum number of reviewers**
  - **Check for linked work items** (tuỳ quy trình)
  - **Limit merge types** (ví dụ chỉ cho phép squash hoặc merge commit)

Khi đã có branch policy, không ai push trực tiếp vào `main` được nữa: mọi thay đổi phải đi qua PR và qua security gate. Push lên `dev` vẫn được scan bởi `security-ci`, nhưng đó là phát hiện (pipeline đỏ), không phải ngăn chặn.

Có thể thêm Build Validation tương tự trên nhánh `dev` nếu muốn chặn cả PR vào `dev`.

## 6. Bảo vệ chính sec-01

Nếu developer sửa được sec-01 thì security gate không còn ý nghĩa. Cần cấu hình:

1. **Branch policy trên sec-01/main:**
   - Require reviewers, trong đó **Automatically included reviewers** là nhóm *Security Team* (Required), áp dụng cho path `/policies/*`, `/templates/*`, `/scripts/*`, `/tools/*`, `/apps/*`, `/pipelines/*`.
   - Build Validation `sec-01-selftest` (Required). Bước này chặn merge registry hoặc policy sai, exception thiếu người duyệt hoặc dài quá 90 ngày, tool chưa có policy, pipeline được sinh ra không đồng bộ, và script bị lỗi.
2. **Quyền repo sec-01:** nhóm Contributors của dev chỉ có **Read**. Chỉ Security Team có Contribute.
3. **Quyền pipeline:** trong **Pipelines → … → Manage security** của 3 pipeline security, bỏ quyền *Edit pipeline* và *Delete pipeline* của dev. Mục đích là để dev không đổi được file YAML mà pipeline trỏ tới hay đổi trigger trong UI.
4. Nếu dùng nhiều nhánh cho sec-01, tạo thêm policy cho mọi nhánh (`*`) để không ai sửa YAML trên nhánh khác rồi trỏ pipeline sang nhánh đó.

## 7. Kiểm thử end-to-end

Dùng code trong `examples/dev-01-smoke/` (xem README trong thư mục đó):

1. Tạo nhánh từ `dev` trên dev-01, copy file mẫu vào, rồi push. `sec-dev-01-ci` phải chạy và chuyển sang màu đỏ.
2. Tạo PR vào `main`. Policy *Security gate* phải chạy, fail, và nút **Complete** bị khoá.
3. Mở run và kiểm tra:
   - Tab **Extensions** (hoặc *Summary*) có bảng *Security gate*.
   - Artifact `security-reports-1` chứa `gate-result.json` (có fingerprint để xin exception).
   - Nếu đã cài extension **SARIF SAST Scans Tab** thì có thêm tab **Scans**.
4. Xoá các lỗi, push lại. Gate pass và PR có thể complete.

## 8. Agent

- Mặc định dùng Microsoft-hosted `ubuntu-latest`, vì agent này có sẵn Docker, git và Python.
- Nếu dùng self-hosted agent: agent cần Docker, git ≥ 2.30, Python 3.12 trong tool cache (cho task `UsePythonVersion`), và cần truy cập được `ghcr.io`, Docker Hub, `semgrep.dev` (registry rules) cùng mirror DB của Trivy.
- Truyền pool qua tham số `pool` của template:

```yaml
extends:
  template: ../templates/security-scan.yml
  parameters:
    mode: pr
    pool:
      name: MySelfHostedPool
```

## 9. Thêm repo ứng dụng khác (dev-02, …)

Xem [scaling.md](scaling.md). Tóm tắt:
1. Thêm entry vào `apps/registry.yaml`, chạy `python tasks.py generate`, tạo PR vào sec-01.
2. Chạy `scripts/onboard_azure.py --app <app>`.
3. Cấp quyền repo và bấm Permit (mục 4).

Script `prepare-target.sh` sẽ fail nếu Build Validation của repo A trỏ nhầm vào pipeline của repo B.

## 10. App repo nằm ở project khác với sec-01

Ví dụ: sec-01 nằm ở project `Security`, còn `dev-02` nằm ở project `Shop` (cùng organization).

### Ràng buộc của Azure DevOps

- **Build Validation chỉ chọn được pipeline của cùng project với repo.** Pipeline được định danh bằng ID trong phạm vi một project, nên branch policy của `Shop/dev-02` không trỏ được tới một pipeline nằm trong project `Security`.
- **Pipeline thì có thể đọc YAML từ repo ở project khác.** Khi tạo pipeline, bạn chọn project chứa repo trước rồi mới chọn repo.

Vì vậy, **pipeline của app được tạo trong project của app** (`Shop`), và YAML vẫn lấy từ `Security/sec-01`. Logic, policy và exception vẫn nằm ở sec-01, không có gì bị copy sang project `Shop`.

```
Project Security                          Project Shop
┌──────────────────────┐                  ┌──────────────────────────────────────┐
│ repo sec-01          │◄── YAML + ───────│ pipelines \security\dev-02\         │
│  apps/dev-02/*.yml   │    templates     │   sec-dev-02-pr / -ci / -full        │
│  templates/ policies/│    (read only)   │ repo dev-02                          │
└──────────────────────┘                  │   main: Build Validation → sec-dev-02-pr
                                          └──────────────────────────────────────┘
```

### Cấu hình

**1. Registry:** khai báo `project` của app:

```yaml
apps:
  - name: dev-02
    project: Shop
```

File pipeline được sinh ra đã ghi sẵn `name: Shop/dev-02`, nên không cần sửa gì thêm.

**2. Tạo pipeline trong project `Shop`:**
- Dùng script: `python scripts/onboard_azure.py --org https://dev.azure.com/<org> --sec-project Security --app dev-02`. Script tự tạo pipeline trong `Shop`, trỏ YAML về `Security/sec-01`.
- Hoặc làm tay trong UI: vào project `Shop` → **New pipeline** → **Azure Repos Git** → chọn project `Security` → repo `sec-01` → **Existing YAML** → `/apps/dev-02/security-pr.yml`. Làm tương tự cho `-ci` và `-full`.

**3. Quyền: giữ *Limit job authorization scope* ở trạng thái bật** (đây là khuyến nghị bảo mật của Microsoft):
- Khi setting này bật, pipeline của `Shop` chạy bằng identity **`Shop Build Service (<org>)`**, và mặc định chỉ đọc được repo trong `Shop`.
- Muốn đọc sec-01, cần cấp quyền cho identity đó ở project `Security`:
  - Cho nó quyền truy cập project `Security`, ví dụ thêm vào nhóm *Readers*.
  - Đặt **Read = Allow** trên repo `sec-01`: **Security project → Project settings → Repositories → sec-01 → Security**.
- Đây là quyền **chỉ đọc**, theo chiều `Shop → sec-01`. Repo sec-01 vẫn chỉ Security team được sửa.
- Nếu *Limit job authorization scope* được bật ở **cấp organization**, project không tự tắt được. Hướng cấp quyền như trên vẫn hoạt động bình thường.

**4. Bấm Permit:** lần chạy đầu tiên, pipeline cần permit **cả hai** repository resource: `self` (sec-01, ở project khác) và `app`.

**5. Branch policy:** tạo Build Validation trên `Shop/dev-02` → `main`, chọn `sec-dev-02-pr`. Pipeline này lúc này đã nằm cùng project nên chọn được. Việc này cần quyền Project Administrator của project `Shop`.

**6. Bảo vệ pipeline nằm ngoài project Security.** Pipeline giờ thuộc project `Shop`, nên cần khoá quyền sửa:
- Vào **Pipelines → folder `\security` → … → Security**: với nhóm *Contributors* (và mọi nhóm không phải Security team), đặt **Edit build pipeline**, **Delete build pipeline**, **Administer build permissions** = **Deny**.
- Lý do: người có quyền sửa pipeline có thể đổi đường dẫn YAML sang một repo khác do họ kiểm soát. Khi đó Build Validation vẫn "pass", nhưng không còn scan gì nữa.
- Project Administrator của `Shop` vẫn luôn xoá được branch policy, giống mọi project khác. Cơ chế này bảo vệ trước developer, không bảo vệ trước admin của project đó. Hãy giới hạn số người có quyền admin và theo dõi **Auditing log** của organization.

### Những gì không đổi

- Repository resource trigger (pipeline CI) hoạt động giữa các project trong cùng organization.
- `prepare-target.sh` so sánh cả **project lẫn tên repo** của PR, nên `Security/dev-01` và `Shop/dev-01` không bị nhầm với nhau.
- Exception và override theo app (`policies/repos/dev-02.yaml`, `policies/exceptions/dev-02.yaml`) vẫn khai báo theo `name` trong registry, không phụ thuộc project.

