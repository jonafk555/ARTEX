# ARTEX 審批介面 Docker 預覽

在專案根目錄使用獨立的 Compose 檔。此預覽會把目前的 Web UI 與模擬資料編譯成靜態頁面，只啟動一個非 root 的 Nginx 容器。它沒有掛載專案目錄、資料庫或 Docker socket。頁面上的審批不會寫入正式資料庫。

```sh
docker compose -f docker-compose.preview.yml up -d --build --wait
docker compose -f docker-compose.preview.yml ps
```

開啟[人工審批頁](http://127.0.0.1:3080/system/intercept/approvals/)。展開第 93 筆可查看紅隊警示，展開第 94 筆可查看寫入時間、路徑和 SHA-256。預設只綁定主機回送位址，可透過 ARTEX_PREVIEW_PORT 變更通訊埠。

前端程式變更後，再執行上面的建置命令。若要暫停預覽，可執行以下命令。

```sh
docker compose -f docker-compose.preview.yml stop
```

主服務的 ARTEX_RED_TEAM_APPROVERS 是後端設定，靜態預覽不會驗證帳號權限。GHCR 版本是否支援該設定，取決於所選映像是否包含對應程式碼。
