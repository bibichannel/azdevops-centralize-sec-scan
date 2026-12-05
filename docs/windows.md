# Làm việc với cisd-security trên Windows

Repo không cần `make`. Mọi tác vụ đều chạy qua `tasks.py` bằng Python:

| Thay cho | Trên Windows (PowerShell / cmd) | Trên macOS / Linux |
|---|---|---|
| `make generate` | `py tasks.py generate` | `python3 tasks.py generate` |
| `make check` | `py tasks.py check` | `python3 tasks.py check` |
| `make test` | `py tasks.py test` | `python3 tasks.py test` |

Nếu máy dùng `python` thay vì launcher `py`, chỉ cần thay `py` bằng `python`.

## Cách 1: Có Python trên máy (khuyến nghị)

Chỉ cần **Python ≥ 3.10** và thư viện **PyYAML**. Không cần quyền admin:

1. **Cài Python** theo một trong các cách sau, tuỳ chính sách công ty:
   - Company Portal / Software Center (nếu IT có cung cấp).
   - Microsoft Store: "Python 3.12". Cách này cài cho riêng user, không cần admin.
   - `winget install Python.Python.3.12 --scope user`.
   - Hoặc bản cài từ python.org, chọn *Install for current user only*.
2. **Cài PyYAML** cho user hiện tại:
   ```powershell
   py -m pip install --user -r scripts/requirements.txt
   # nếu đi qua proxy công ty:
   py -m pip install --user -r scripts/requirements.txt --proxy http://<proxy>:<port>
   ```
3. **Chạy:**
   ```powershell
   py tasks.py generate
   py tasks.py check
   ```

Trên Windows, `py tasks.py test` chạy được các test của gate và generator. Các test cần bash và git (giả lập agent Linux) sẽ tự skip. Chúng vẫn chạy đầy đủ trong pipeline `selftest` trên Azure.

## Cách 2: Không cài được Python, chạy generator trên Azure

1. Tạo pipeline `cisd-security-generate` từ `/pipelines/generate.yml`. Chỉ cần làm một lần.
2. Sửa `apps/registry.yaml` trên một branch (có thể sửa ngay trên web của Azure Repos hoặc GitHub), rồi push.
3. Chạy tay `cisd-security-generate` trên branch đó.
4. Tải artifact `generated-apps`. Copy thư mục `apps/` và `modules/generated/` trong đó đè vào repo, hoặc chạy `git apply generated.patch`.
5. Commit và push. Pipeline `selftest` sẽ xác nhận mọi thứ đã đồng bộ.

Pipeline này không push code, nên build service không cần quyền ghi vào cisd-security.

## Lưu ý khi commit từ Windows

- **Line ending:** file `.gitattributes` của repo ép mọi file về **LF**. Nếu file `.sh` hoặc `tool.env` bị lưu với CRLF, bash trên agent Linux sẽ báo lỗi `$'\r': command not found`. Nên dùng VS Code hoặc editor tôn trọng `.gitattributes` và `.editorconfig`. Nếu đã lỡ commit file CRLF, chạy `git add --renormalize .` rồi commit lại.
- **Quyền thực thi:** Windows không có bit `+x`. Pipeline luôn gọi script bằng `bash "<file>.sh"`, nên script mới thêm từ Windows vẫn chạy được.
- **Onboarding:** `scripts/onboard_azure.py` chạy được trên Windows nếu đã cài Azure CLI (`az`). Nếu không cài được `az`, làm theo các bước thủ công trong [setup-azure-devops.md](setup-azure-devops.md).
- **Compliance audit / Required template check:** `scripts/compliance_audit.py` và `scripts/configure_checks.py` chỉ cần Python + PyYAML (không cần `az`). Trong PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"; py scripts\compliance_audit.py --org https://dev.azure.com/<org>`.
