# Smoke test cho security gate

Code ở đây **cố tình có lỗi**. Dùng nó để xác nhận pipeline thực sự chặn được merge. **Không merge** các file này vào `main` của dev-01.

| File | Lỗi | Tool | Kết quả mong đợi |
|---|---|---|---|
| `requirements.txt` | `PyYAML==5.3` (CVE-2020-14343, CRITICAL) | Trivy | blocking |
| `app.py` | `subprocess.run(..., shell=True)` với input người dùng | Semgrep (`p/python`) | blocking (ERROR) |
| `app.py` | `eval()` với input động | Semgrep (rule `sec01.python.eval-exec-on-dynamic-input`) | blocking |
| `app.py` | `requests.get` không có timeout | Semgrep (rule `sec01.python.requests-without-timeout`) | warning |
| `.semgrepignore` | cố gắng tắt Semgrep | prepare-target | bị bỏ qua, có warning |
| secret giả (tự tạo, xem dưới) | token dạng GitHub PAT | Gitleaks | blocking |

## Cách dùng

```bash
# trong clone của dev-01
git checkout dev && git checkout -b test/security-gate
cp -r <sec-01>/examples/dev-01-smoke/. smoke/
# tạo một secret GIẢ nhưng đúng định dạng (không bao giờ dùng token thật):
python3 -c "import secrets,string; print('GITHUB_TOKEN = \"ghp_' + ''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(36)) + '\"')" > smoke/settings.py
git add smoke && git commit -m "test: security gate smoke test"
git push -u origin test/security-gate
```

Sau đó tạo PR từ `test/security-gate` vào `main`. Policy *Security gate* phải **fail** và nút Complete bị khoá. Kiểm tra xong thì abandon PR và xoá nhánh.

File `.semgrepignore` (ở bất kỳ cấp thư mục nào) sẽ bị pipeline bỏ qua. Trong summary của run phải có mục *Repository-level suppression files were ignored*.
