# Sơ đồ

README hiển thị các sơ đồ này dưới dạng file SVG, nên trên GitHub và Azure Repos trông giống nhau. Mỗi file `.svg` được render từ file `.mmd` cùng tên bằng [beautiful-mermaid](https://www.npmjs.com/package/beautiful-mermaid) (qua skill pretty-mermaid), với theme `github-light`.

Muốn sửa sơ đồ, sửa file `.mmd` rồi render lại. Chạy từ thư mục của skill pretty-mermaid (chạy `npm install` ở đó một lần):

```bash
for f in /path/to/repo/docs/diagrams/*.mmd; do node scripts/render.mjs -i "$f" -o "${f%.mmd}.svg" --theme github-light; done
```

Commit file `.mmd` và `.svg` cùng nhau.

Quy ước:

- Các node thuộc cùng một chỗ nằm trong một `subgraph`, đặt tên theo repo và người sở hữu.
- Màu lấy từ các dòng `classDef` ở cuối mỗi file: `sec` (xanh dương) cho phần do Security sở hữu, `app` (xanh lá) cho phần do team app sở hữu, `stop` (đỏ) cho kết quả bị chặn, `plain` cho ô trung tính.
- Kết quả bị chặn dùng hình lục giác `{{...}}`, dữ liệu lưu trữ dùng hình trụ `[(...)]`, để ý nghĩa không chỉ dựa vào màu.
- Mỗi node có một tiêu đề ngắn và một hai dòng ngắn, xuống dòng bằng `<br/>`. Renderer bỏ qua `<b>` và chữ đậm Markdown.
