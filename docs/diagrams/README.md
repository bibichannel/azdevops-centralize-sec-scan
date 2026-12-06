# Sơ đồ

README hiển thị các sơ đồ này dưới dạng file SVG, nên trên GitHub và Azure Repos trông giống nhau. Mỗi file `.svg` được render từ file `.mmd` cùng tên, dùng màu và font trong `mermaid-config.json`.

Muốn sửa sơ đồ, sửa file `.mmd` rồi render lại bằng [mermaid-cli](https://github.com/mermaid-js/mermaid-cli):

```bash
cd docs/diagrams
for f in *.mmd; do npx -y @mermaid-js/mermaid-cli -c mermaid-config.json -b white -i "$f" -o "${f%.mmd}.svg"; done
```

Commit file `.mmd` và `.svg` cùng nhau. Màu của các node lấy từ các dòng `classDef` ở cuối mỗi file: `sec` cho phần do Security sở hữu, `app` cho phần do team app sở hữu, `stop` cho kết quả bị chặn.
