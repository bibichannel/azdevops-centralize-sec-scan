# Chạy trên máy agent riêng (self-hosted)

Mặc định, mọi job bảo mật chạy trên máy ảo do Microsoft cấp (`ubuntu-latest`). Trang này hướng dẫn chuyển chúng sang máy agent của bạn, ví dụ pool `ubuntu` có agent `ubuntu-01`.

## Chuyển job bảo mật sang pool của bạn

```bash
python tasks.py generate                                   # (nếu cần) sinh lại file theo trạng thái hiện tại
python scripts/generate_pipelines.py --set-pool ubuntu     # mọi job bảo mật chạy trên pool "ubuntu"
python scripts/generate_pipelines.py --set-pool ubuntu --pool-demand "Agent.Name -equals ubuntu-01"   # chỉ chạy trên agent ubuntu-01
python scripts/generate_pipelines.py --set-pool vmImage:ubuntu-latest                                 # quay lại máy của Microsoft
python tasks.py check
```

Tên pool phải được ghi ở nhiều file, vì mỗi nơi được Azure đọc vào một thời điểm khác nhau. Lệnh `--set-pool` sửa tất cả các chỗ đó cùng lúc, rồi sinh lại pipeline:

| File | Vì sao cần ghi tên pool ở đây |
|---|---|
| `apps/registry.yaml`, mục `defaults.pool` | Đây là nơi gốc. Các pipeline của team Security (`sec-<app>-*`) lấy pool từ đây |
| `modules/source-scan-job.yml`, `modules/image-scan-job.yml` (giá trị mặc định của tham số `pool`) | Envelope dùng giá trị này. Template không đọc được file registry lúc Azure dựng pipeline, nên phải ghi sẵn |
| `templates/security-scan.yml` | Giá trị mặc định cho pipeline của team Security |
| `pipelines/*.yml` | Các pipeline selftest, compliance audit, generate |

Nếu các chỗ này ghi khác nhau, `python tasks.py check` sẽ báo lỗi. Team app không chọn được agent cho job bảo mật, vì envelope không có tham số pool.

Với quickstart, khai báo agent trong `quickstart/azure-demo.yaml`:

```yaml
agent:
  pool: ubuntu          # tên pool trong Organization settings > Agent pools
  name: ubuntu-01       # tuỳ chọn: chỉ chạy mọi job trên agent này
```

Script quickstart sẽ kiểm tra pool và agent có tồn tại không. Nếu tên sai, nó liệt kê các pool và agent đang có. Nó cũng kiểm tra agent có đang online không, thêm pool vào cả hai project nếu thiếu, và cấp quyền dùng pool cho các pipeline, nên bạn không phải bấm *Permit*.

## Máy agent cần cài gì

| Thành phần | Vì sao cần | Cách cài trên Ubuntu |
|---|---|---|
| Docker, và user chạy agent phải thuộc nhóm `docker` | Mọi công cụ scan chạy trong container | `apt install docker.io && usermod -aG docker <agent-user>`, rồi khởi động lại agent |
| git 2.30 trở lên | Lấy code và tính các commit cần scan | `apt install git` |
| Python 3.9 trở lên, kèm module venv | `scripts/setup-python.sh` tạo môi trường Python riêng cho mỗi job. Project không dùng task `UsePythonVersion@0`, vì trên máy tự dựng task này cần cài Python bằng tay vào một thư mục đặc biệt | `apt install python3 python3-venv` |
| shellcheck (chỉ cho selftest) | Nếu thiếu, bước ShellCheck trong selftest sẽ fail thay vì bỏ qua | `apt install shellcheck` |
| bash, coreutils (`sha256sum`), tar | Các script cần | Có sẵn |
| Kết nối mạng ra ngoài tới `ghcr.io`, Docker Hub, `semgrep.dev`, PyPI và nơi chứa dữ liệu của Trivy (`ghcr.io/aquasecurity`, `mirror.gcr.io`) | Tải image của công cụ, bộ luật, dữ liệu lỗ hổng và PyYAML | Mở trên proxy hoặc firewall |

Sau khi cài thêm phần mềm hoặc thêm user vào nhóm `docker`, phải khởi động lại service của agent: chạy `sudo ./svc.sh stop && sudo ./svc.sh start` trong thư mục agent. Agent chỉ nhận ra phần mềm mới và nhóm mới khi khởi động. Kiểm tra bằng lệnh `sudo -u <agent-user> docker info`, và xem trong Organization settings → Agent pools → `<pool>` → Agents → `<agent>` → Capabilities.

Agent phải đang online. Pool phải được thêm vào mọi project có pipeline (Project settings → Agent pools → Add pool), kể cả project của app nếu app nằm ở project khác.

## Khác biệt so với máy của Microsoft

- Thư mục làm việc được giữ lại giữa các lần chạy. Job bảo mật đặt `workspace: clean: all` để luôn bắt đầu từ thư mục trống, không dùng lại report hay image cũ.
- Một agent chỉ chạy một job mỗi lúc. Nếu chỉ có một agent, các stage bảo mật, stage build, PR gate và full scan phải xếp hàng lần lượt. Một PR có thể chờ lâu hơn.
- Ổ đĩa đầy dần. Image của công cụ scan và image do `save-image` tạo ra nằm lại trên máy. Nên dọn định kỳ, ví dụ đặt cron chạy `docker system prune -af --filter "until=72h"`.
- Dữ liệu lỗ hổng của Trivy nằm trong thư mục tạm của job, nên mỗi job tải lại. Muốn giữ lại giữa các lần chạy, đặt thiết lập `TRIVY_CACHE_DIR` trong registry thành một thư mục mà chỉ user chạy agent được ghi.

## Khuyến nghị bảo mật khi dùng thật

Trên máy agent riêng, job build của app và job bảo mật chạy trên cùng một máy. Code của app do team app kiểm soát, nên nó có thể để lại một tiến trình chạy ngầm, sửa file của user agent, hoặc tạo một image giả trùng tên với image của công cụ scan. Image của công cụ được tải lại trước mỗi lần chạy, nhưng như vậy chưa đủ để coi máy là sạch.

- Dùng một pool riêng cho job bảo mật, ví dụ pool `security`. Pipeline của app build trên pool khác.
- Tốt nhất là dùng agent một lần: mỗi job chạy trên một máy mới, chạy xong là xoá. Ví dụ Azure Virtual Machine Scale Set agents, hoặc container agent tạo mới cho mỗi job.
- Cố định image của công cụ scan theo digest (`TOOL_IMAGE=...@sha256:...`) thay vì theo tag. Digest là mã của đúng một bản image, không ai thay được.

Với môi trường test chỉ có một agent `ubuntu-01`, dùng chung một pool là đủ.
