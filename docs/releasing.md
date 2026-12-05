# Phát hành envelope

Pipeline của các app pin envelope theo **tag** (`ref: refs/tags/v2`), không theo `main`. Nhờ vậy một thay đổi trên `main` của cisd-security không làm hỏng pipeline của mọi team cùng lúc, và các check biết chính xác bản nào được phép.

## Thứ gì theo tag, thứ gì áp dụng ngay

| Thay đổi | Áp dụng cho app khi nào |
|---|---|
| `templates/`, `modules/`, `scripts/`, `tools/` (logic scan, image và config của scanner) | Khi app chuyển sang tag mới |
| `apps/registry.yaml`, `policies/` (tool bật/tắt, settings, ngưỡng, exception, kill switch) | **Ngay lần chạy tiếp theo** sau khi merge vào `main` |
| `apps/<app>/security-*.yml` (pipeline do security sở hữu) | Ngay sau khi merge vào `main` |

Cách làm: job bảo mật checkout cisd-security tại tag mà app pin (code), rồi `scripts/load-config.sh` fetch **chỉ** `apps/registry.yaml` và `policies/` từ `main` (biến `CISD_CONFIG_REF`). Nhờ vậy một exception mới hay một kill switch có hiệu lực ngay, không cần chờ các team đổi tag.

Hệ quả cần nhớ:
- **Không đổi schema cấu hình mà không phát hành bản mới.** Nếu `registry.yaml` hoặc `security-gates.yaml` trên `main` có `version` mà release cũ không hiểu, `resolve_app.py` dùng cấu hình đi kèm release đó (có warning) thay vì làm hỏng mọi pipeline. Khi đó exception/switch mới không có hiệu lực với app còn dùng tag cũ.
- **Chỉ bật tool mới cho app đã dùng release có tool đó.** Cấu hình trên `main` bật một tool mà tag của app chưa có thì job bảo mật fail (fail closed, thông báo `unknown tool`).
- Nếu job không fetch được `main` (thiếu quyền), nó dùng cấu hình của tag và ghi warning.

## Quy trình phát hành bản mới

1. PR vào `main` → `selftest` pass → **2 reviewer** của Security team duyệt (branch policy, xem [setup-azure-devops.md](setup-azure-devops.md#6-bảo-vệ-chính-cisd-security)).
2. Tăng `VERSION` và `CISD_ENVELOPE_VERSION` trong `templates/envelope.yml` (test kiểm tra hai giá trị trùng nhau).
3. Thử với một app: tạo pipeline tạm trỏ `ref: refs/heads/<nhánh>` hoặc tag thử `v3-rc1`.
4. Tạo tag: `git tag v3 && git push origin v3`. Chỉ Security team có quyền tạo tag (**Repos → cisd-security → Security → Create tag**).
5. Thêm vào `policies/compliance.yaml`: `allowed_envelope_refs: [refs/tags/v2, refs/tags/v3]`, `allowed_envelope_versions: ["2.0.0", "3.0.0"]`.
6. Thêm required template thứ hai (`refs/tags/v3`) vào environment / service connection.
7. Sửa `security.envelope_ref` trong registry → `python tasks.py generate` để starter mới trỏ `v3`; thông báo các team đổi `ref`.
8. Hết hạn chuyển đổi: bỏ `v2` khỏi compliance và khỏi Required template check. Compliance audit sẽ liệt kê các app còn dùng `v2`.

## Bản vá khẩn

Lỗi làm hỏng pipeline của mọi app:
- Nếu lỗi nằm ở scanner (false positive hàng loạt, image hỏng): dùng **kill switch** ([security-gates.md](security-gates.md#kill-switch)), không cần phát hành.
- Nếu lỗi nằm ở template/script: sửa trên `main`, rồi dời tag hiện tại (`git tag -f v2 <commit> && git push -f origin v2`). Ghi rõ trong PR. Tag dời lại không đổi được lịch sử các run cũ, nhưng run mới sẽ dùng bản vá.
