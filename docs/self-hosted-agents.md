# Self-hosted agents

Mặc định mọi job bảo mật chạy trên Microsoft-hosted `ubuntu-latest`. Để chạy trên agent của bạn (ví dụ pool `ubuntu`, agent `ubuntu-01`):

```bash
python tasks.py generate                                   # (nếu cần) trạng thái hiện tại
python scripts/generate_pipelines.py --set-pool ubuntu     # mọi job bảo mật -> pool "ubuntu"
python scripts/generate_pipelines.py --set-pool ubuntu --pool-demand "Agent.Name -equals ubuntu-01"   # ghim 1 agent
python scripts/generate_pipelines.py --set-pool vmImage:ubuntu-latest                                 # quay lại hosted
python tasks.py check
```

`--set-pool` sửa **một quyết định** ở mọi nơi nó phải có mặt, rồi sinh lại pipeline:

| File | Vì sao phải có bản sao |
|---|---|
| `apps/registry.yaml` → `defaults.pool` | Nguồn gốc; pipeline do security sở hữu (`sec-<app>-*`) lấy từ đây |
| `modules/source-scan-job.yml`, `modules/image-scan-job.yml` (default của tham số `pool`) | Envelope dùng default này. Template expression không đọc được registry lúc compile |
| `templates/security-scan.yml` | Default của pipeline do security sở hữu |
| `pipelines/*.yml` | selftest, compliance audit, generate |

`python tasks.py check` báo lỗi nếu các bản sao này lệch nhau. Team app **không** chọn được agent cho job bảo mật: pool không phải tham số của envelope.

Với quickstart, khai báo trong `quickstart/azure-demo.yaml`:

```yaml
agent:
  pool: ubuntu          # tên pool trong Organization settings > Agent pools
  name: ubuntu-01       # tuỳ chọn: ghim mọi job vào agent này
```

Script kiểm tra pool và agent có tồn tại không (nếu sai tên sẽ liệt kê các pool/agent đang có), agent có online không, thêm pool vào cả hai project nếu thiếu, và cấp quyền dùng pool cho các pipeline (không cần bấm *Permit*).

## Agent cần gì

| Thành phần | Vì sao | Ubuntu |
|---|---|---|
| Docker, user chạy agent thuộc group `docker` | Mọi scanner chạy trong container đã pin | `apt install docker.io && usermod -aG docker <agent-user>`, rồi restart agent |
| git ≥ 2.30 | Checkout, tính phạm vi commit | `apt install git` |
| Python ≥ 3.9 **và module venv** | `scripts/setup-python.sh` tạo virtualenv cho mỗi job (không dùng `UsePythonVersion@0`, vì task này cần tool cache được điền tay trên self-hosted) | `apt install python3 python3-venv` |
| shellcheck (chỉ cho selftest) | Bước ShellCheck của selftest **fail** thay vì bỏ qua nếu thiếu | `apt install shellcheck` |
| bash, coreutils (`sha256sum`), tar | Script | có sẵn |
| Mạng ra: `ghcr.io`, Docker Hub, `semgrep.dev`, PyPI, DB của Trivy (`ghcr.io/aquasecurity`, `mirror.gcr.io`) | Tải image scanner, rules, DB, PyYAML | proxy/firewall |

Sau khi cài công cụ hoặc thêm user vào group `docker`, **restart service của agent** (`sudo ./svc.sh stop && sudo ./svc.sh start` trong thư mục agent). Agent chỉ quét capabilities và nhận group mới khi khởi động. Kiểm tra bằng `sudo -u <agent-user> docker info`, và xem Organization settings → Agent pools → `<pool>` → Agents → `<agent>` → Capabilities.

Agent phải **online**, và pool phải được thêm vào mọi project có pipeline (Project settings → Agent pools → Add pool), kể cả project của app khi app ở project khác.

## Khác biệt so với hosted

- **Workspace được giữ giữa các run.** Job bảo mật đặt `workspace: clean: all` nên luôn bắt đầu sạch (không dùng lại report hay image cũ).
- **Một agent = chạy tuần tự.** Với một agent, stage bảo mật, build, PR gate và full scan xếp hàng lần lượt. Một PR có thể chờ lâu hơn.
- **Ổ đĩa.** Image của scanner và image do `save-image` tạo nằm lại trên agent. Nên dọn định kỳ (`docker system prune -af --filter "until=72h"`, ví dụ bằng cron).
- **Cache Trivy** nằm trong thư mục tạm của job, nên mỗi job tải DB lại. Muốn dùng cache cố định, đặt setting `TRIVY_CACHE_DIR` trong registry thành một thư mục **chỉ user của agent ghi được**.

## Khuyến nghị bảo mật khi dùng thật

Trên self-hosted agent, job build của app và job bảo mật **dùng chung máy**. Code của app (do team app kiểm soát) có thể để lại tiến trình chạy ngầm, sửa file của user agent, hoặc gắn tag image giả trùng tên image scanner. Image scanner được `docker pull` lại trước mỗi lần chạy, nhưng như vậy chưa đủ để coi máy là sạch.

- Dùng **pool riêng cho job bảo mật** (ví dụ `security`). Pipeline của app build trên pool khác.
- Tốt nhất là agent **dùng một lần** (Azure Virtual Machine Scale Set agents hoặc container agent tạo mới mỗi job).
- Pin image scanner theo **digest** (`TOOL_IMAGE=...@sha256:...`) thay vì tag.

Với môi trường test (một agent `ubuntu-01`), dùng chung một pool là đủ.
