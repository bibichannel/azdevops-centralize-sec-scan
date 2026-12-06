# Làm việc với cicd-security trên Windows

Repo không cần `make`. Mọi lệnh đều chạy qua file `tasks.py` bằng Python:

| Lệnh trên Linux có make | Trên Windows (PowerShell hoặc cmd) | Trên macOS hoặc Linux |
|---|---|---|
| `make generate` | `py tasks.py generate` | `python3 tasks.py generate` |
| `make check` | `py tasks.py check` | `python3 tasks.py check` |
| `make test` | `py tasks.py test` | `python3 tasks.py test` |

Nếu máy bạn dùng lệnh `python` thay vì `py`, chỉ cần đổi `py` thành `python`.

## Cách 1: cài Python trên máy (nên dùng)

Bạn chỉ cần Python 3.9 trở lên và thư viện PyYAML. Không cần quyền admin.

1. Cài Python theo một trong các cách sau, tuỳ chính sách của công ty:
   - Qua Company Portal hoặc Software Center, nếu IT có cung cấp.
   - Qua Microsoft Store, tìm "Python 3.12". Cách này chỉ cài cho user của bạn, không cần admin.
   - Bằng lệnh `winget install Python.Python.3.12 --scope user`.
   - Bằng bộ cài từ python.org, chọn *Install for current user only*.
2. Cài PyYAML cho user của bạn:
   ```powershell
   py -m pip install --user -r scripts/requirements.txt
   # nếu mạng công ty đi qua proxy:
   py -m pip install --user -r scripts/requirements.txt --proxy http://<proxy>:<port>
   ```
3. Chạy thử:
   ```powershell
   py tasks.py generate
   py tasks.py check
   ```

Trên Windows, `py tasks.py test` chạy được các test của gate và của bộ sinh file. Các test cần bash và git (mô phỏng máy agent Linux) sẽ tự bỏ qua. Các test đó vẫn chạy đầy đủ trong pipeline `selftest` trên Azure.

## Cách 2: không cài được Python, sinh file trên Azure

1. Tạo pipeline `cicd-security-generate` từ `/pipelines/generate.yml`. Chỉ cần làm một lần.
2. Sửa `apps/registry.yaml` trên một nhánh riêng. Có thể sửa ngay trên web của Azure Repos hoặc GitHub. Rồi đẩy lên.
3. Chạy tay `cicd-security-generate` trên nhánh đó.
4. Tải artifact `generated-apps` về. Copy thư mục `apps/` và `modules/generated/` trong đó đè lên repo, hoặc chạy `git apply generated.patch`.
5. Commit và đẩy lên. Pipeline `selftest` sẽ xác nhận mọi file đã khớp nhau.

Pipeline này không đẩy code, nên build service không cần quyền ghi vào cicd-security.

## Lưu ý khi commit từ Windows

- Ký tự xuống dòng: Windows dùng CRLF, còn Linux dùng LF. File `.gitattributes` của repo ép mọi file về LF. Nếu một file `.sh` hoặc `tool.env` bị lưu với CRLF, bash trên máy agent Linux sẽ báo lỗi `$'\r': command not found`. Nên dùng VS Code hoặc trình soạn thảo đọc được `.gitattributes` và `.editorconfig`. Nếu lỡ commit file CRLF, chạy `git add --renormalize .` rồi commit lại.
- Quyền chạy file: Windows không có quyền `+x` như Linux. Pipeline luôn gọi script bằng `bash "<file>.sh"`, nên script thêm từ Windows vẫn chạy được.
- Đăng ký app: `scripts/onboard_azure.py` chạy được trên Windows nếu đã cài Azure CLI (`az`). Nếu không cài được `az`, làm theo các bước bằng tay trong [setup-azure-devops.md](setup-azure-devops.md).
- Compliance audit và Required template check: `scripts/compliance_audit.py` và `scripts/configure_checks.py` chỉ cần Python và PyYAML, không cần `az`. Trong PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"; py scripts\compliance_audit.py --org https://dev.azure.com/<org>`.
