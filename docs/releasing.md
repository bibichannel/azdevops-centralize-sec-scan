# Phát hành phiên bản envelope mới

Pipeline của các app dùng envelope theo tag, ví dụ `ref: refs/tags/v2`, chứ không theo nhánh `main`. Có hai lý do:

- Khi team Security sửa code trên `main`, pipeline của các app không bị ảnh hưởng ngay. Một lỗi trong bản sửa không thể làm hỏng pipeline của mọi team cùng lúc.
- Các bước kiểm tra (Required template check, compliance audit) biết chính xác phiên bản nào được phép dùng.

## Phần nào theo tag, phần nào áp dụng ngay

| Thay đổi | Khi nào áp dụng cho app |
|---|---|
| `templates/`, `modules/`, `scripts/`, `tools/` (logic scan, image và cấu hình của công cụ) | Khi app chuyển sang tag mới |
| `apps/registry.yaml`, `policies/` (bật tắt công cụ, thiết lập, mức chặn, exception, kill switch) | Ngay lần chạy tiếp theo sau khi gộp vào `main` |
| `apps/<app>/security-*.yml` (pipeline của team Security) | Ngay sau khi gộp vào `main` |

Cách hệ thống làm được điều này: job bảo mật lấy code của cicd-security tại đúng tag mà app dùng. Sau đó `scripts/load-config.sh` lấy thêm từ `main` hai thứ: file `apps/registry.yaml` và thư mục `policies/`. Biến `CICD_CONFIG_REF` quyết định đọc thiết lập từ đâu. Nhờ vậy một exception mới hay một kill switch có hiệu lực ngay, không cần chờ các team đổi tag.

Có ba hệ quả cần nhớ:

- Không đổi cấu trúc file thiết lập mà không phát hành bản mới. Mỗi file thiết lập có trường `version`. Nếu file trên `main` có `version` mà phiên bản envelope cũ không hiểu, `resolve_app.py` sẽ dùng thiết lập đi kèm phiên bản cũ đó và ghi cảnh báo, thay vì làm hỏng mọi pipeline. Hậu quả là exception và kill switch mới không có tác dụng với app còn dùng tag cũ.
- Chỉ bật công cụ mới cho app đã dùng phiên bản có công cụ đó. Nếu thiết lập trên `main` bật một công cụ mà tag của app chưa có, job bảo mật sẽ fail với thông báo `unknown tool`.
- Nếu job không đọc được `main` (thường do thiếu quyền), nó dùng thiết lập đi kèm tag và ghi cảnh báo.

## Các bước phát hành bản mới

1. Tạo PR vào `main`. PR phải qua `selftest` và được 2 người trong team Security duyệt (xem [setup-azure-devops.md](setup-azure-devops.md#6-bảo-vệ-chính-cicd-security)).
2. Tăng số phiên bản trong file `VERSION` và trong `CICD_ENVELOPE_VERSION` của `templates/envelope.yml`. Test sẽ kiểm tra hai giá trị này giống nhau.
3. Thử với một app trước. Tạo một pipeline tạm trỏ `ref: refs/heads/<nhánh>`, hoặc tạo một tag thử như `v3-rc1`.
4. Tạo tag: `git tag v3 && git push origin v3`. Chỉ team Security có quyền tạo tag (**Repos → cicd-security → Security → Create tag**).
5. Thêm phiên bản mới vào `policies/compliance.yaml`: `allowed_envelope_refs: [refs/tags/v2, refs/tags/v3]` và `allowed_envelope_versions: ["2.0.0", "3.0.0"]`.
6. Thêm một required template thứ hai, trỏ tới `refs/tags/v3`, trên các environment và service connection.
7. Sửa `security.envelope_ref` trong registry, rồi chạy `python tasks.py generate` để các file mẫu mới trỏ tới `v3`. Thông báo cho các team đổi `ref` sang `v3`.
8. Khi hết thời gian chuyển đổi, xoá `v2` khỏi `policies/compliance.yaml` và khỏi Required template check. Compliance audit sẽ liệt kê những app còn dùng `v2`.

## Vá lỗi khẩn

Nếu có lỗi làm hỏng pipeline của mọi app:

- Lỗi nằm ở công cụ scan, ví dụ báo sai hàng loạt hoặc image bị hỏng: dùng kill switch ([security-gates.md](security-gates.md#5-kill-switch)). Không cần phát hành bản mới.
- Lỗi nằm ở template hoặc script: sửa trên `main`, rồi dời tag hiện tại sang commit đã sửa (`git tag -f v2 <commit> && git push -f origin v2`). Ghi rõ việc này trong PR. Dời tag không thay đổi được các lần chạy cũ, nhưng mọi lần chạy mới sẽ dùng bản đã vá.
