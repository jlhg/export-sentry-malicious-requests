#!/bin/bash

# =============================================================================
# Sentry 惡意請求匯出分析腳本
# =============================================================================
# 功能: 從 Sentry Clickhouse 資料庫中提取 failure rate 100% 的請求
#       並產生詳細的分析報告,用於設定 WAF 規則
#
# MIT License
# Copyright (c) 2025 Jian-Long Huang
# =============================================================================

set -e  # 遇到錯誤即停止

# 設定變數
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKER_COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
OUTPUT_CSV="${SCRIPT_DIR}/malicious_requests_100_failure.csv"
OUTPUT_MD="${SCRIPT_DIR}/malicious_requests_analysis.md"
TIMESTAMP=$(date +"%Y-%m-%d %H:%M:%S")

# =============================================================================
# 輔助函數
# =============================================================================

print_header() {
    echo "================================================"
    echo "$1"
    echo "================================================"
}

print_info() {
    echo "[INFO] $1"
}

print_warning() {
    echo "[WARNING] $1"
}

print_error() {
    echo "[ERROR] $1"
}

# =============================================================================
# 主要功能
# =============================================================================

# 檢查 Docker Compose 服務狀態
check_services() {
    print_header "檢查服務狀態"

    if ! docker compose -f "$DOCKER_COMPOSE_FILE" ps clickhouse | grep -q "Up"; then
        print_error "Clickhouse 服務未運行"
        exit 1
    fi

    print_info "Clickhouse 服務運行中 ✓"
}

# 從 Clickhouse 匯出資料
export_data() {
    print_header "從 Clickhouse 匯出惡意請求資料"

    print_info "執行查詢中... (可能需要 1-2 分鐘)"

    docker compose -f "$DOCKER_COMPOSE_FILE" exec -T clickhouse clickhouse-client --query "
SELECT
    http_method,
    transaction_name,
    COUNT(*) as total_requests,
    countIf(transaction_status = 5) as not_found_404,
    countIf(transaction_status = 13) as internal_error_5xx,
    countIf(transaction_status = 16) as unauthenticated_401,
    countIf(transaction_status NOT IN (0, 2, 5, 13, 16)) as other_errors,
    MIN(finish_ts) as first_seen,
    MAX(finish_ts) as last_seen
FROM default.transactions_local
WHERE http_method IS NOT NULL
  AND http_method != ''
  AND transaction_name IS NOT NULL
  AND transaction_name != ''
GROUP BY http_method, transaction_name
HAVING countIf(transaction_status NOT IN (0, 2)) * 100.0 / COUNT(*) = 100 AND COUNT(*) >= 1
ORDER BY total_requests DESC
FORMAT CSVWithNames
" > "$OUTPUT_CSV" 2>&1

    if [ ! -f "$OUTPUT_CSV" ] || [ ! -s "$OUTPUT_CSV" ]; then
        print_error "匯出失敗"
        exit 1
    fi

    local line_count=$(wc -l < "$OUTPUT_CSV")
    local file_size=$(ls -lh "$OUTPUT_CSV" | awk '{print $5}')

    print_info "匯出完成 ✓"
    print_info "  檔案: $OUTPUT_CSV"
    print_info "  行數: $line_count"
    print_info "  大小: $file_size"
}

# 取得資料統計資訊
get_statistics() {
    print_info "收集統計資訊..." >&2

    # 取得時間範圍
    local time_range=$(docker compose -f "$DOCKER_COMPOSE_FILE" exec -T clickhouse clickhouse-client --query "
SELECT
    MIN(finish_ts) as earliest,
    MAX(finish_ts) as latest,
    dateDiff('day', MIN(finish_ts), MAX(finish_ts)) as days
FROM default.transactions_local
FORMAT TSV
" 2>/dev/null)

    echo "$time_range"
}

# 分析攻擊模式
analyze_patterns() {
    print_info "分析攻擊模式..." >&2

    tail -n +2 "$OUTPUT_CSV" | awk -F',' '{
        path = $2
        gsub(/"/, "", path)

        # 分類攻擊模式
        if (path ~ /\.(git|env|config|sql|bak|old|log|conf)/) category="敏感檔案探測"
        else if (path ~ /(phpinfo|php|wp-|wordpress|xmlrpc)/) category="PHP/WordPress"
        else if (path ~ /(admin|manager|console|dashboard)/) category="後台探測"
        else if (path ~ /\.(js|css|json|xml|yml|yaml)/) category="設定檔探測"
        else if (path ~ /(api|graphql|swagger)/) category="API探測"
        else if (path ~ /(\.\.\/|%2e%2e|etc\/passwd|proc\/self)/) category="目錄遍歷"
        else if (path ~ /(script|eval|exec|cmd|shell)/) category="命令注入"
        else if (path ~ /(\?|&|=|%|<|>|SELECT|UNION)/) category="SQL注入/XSS"
        else if (path ~ /^\*/ || path ~ /\*$/) category="通配符攻擊"
        else category="其他"

        count[category] += $3
        total += $3
    }
    END {
        for (cat in count) {
            printf "%s|%d|%.2f\n", cat, count[cat], (count[cat] * 100.0 / total)
        }
    }' | sort -t'|' -k2 -nr
}

# 產生分析報告
generate_report() {
    print_header "產生分析報告"

    local stats=$(get_statistics)
    local earliest=$(echo "$stats" | cut -f1)
    local latest=$(echo "$stats" | cut -f2)
    local days=$(echo "$stats" | cut -f3)
    local pattern_count=$(($(wc -l < "$OUTPUT_CSV") - 1))
    local total_requests=$(tail -n +2 "$OUTPUT_CSV" | awk -F',' '{sum += $3} END {print sum}')

    print_info "產生 Markdown 報告..."

    # 開始寫入報告
    cat > "$OUTPUT_MD" << EOF
# Backend Failure Rate 100% 惡意請求分析報告

> 產生時間: ${TIMESTAMP}

---

## 📊 資料概述

- **資料來源**: Sentry Clickhouse (transactions_local)
- **時間範圍**: ${earliest} 至 ${latest} (${days} 天)
- **總計模式數**: ${pattern_count} 個 HTTP method + transaction 組合
- **總請求次數**: ${total_requests} 次惡意請求

---

## 🎯 攻擊模式分類統計

| 攻擊類型 | 請求次數 | 佔比 |
|---------|---------|------|
EOF

    # 加入攻擊模式統計
    analyze_patterns | while IFS='|' read -r category count percentage; do
        echo "| ${category} | ${count} | ${percentage}% |" >> "$OUTPUT_MD"
    done

    # 加入 Top 20 惡意請求
    cat >> "$OUTPUT_MD" << 'EOF'

---

## 🔝 Top 20 惡意請求路徑

| HTTP Method | 路徑 | 請求次數 | 錯誤類型 |
|------------|------|---------|---------|
EOF

    head -21 "$OUTPUT_CSV" | tail -20 | awk -F',' '
{
    method = $1
    path = $2
    count = $3
    error_5xx = $5

    gsub(/"/, "", method)
    gsub(/"/, "", path)

    if (error_5xx > 0) error_type = "5xx"
    else error_type = "其他"

    print "| " method " | `" path "` | " count " | " error_type " |"
}' >> "$OUTPUT_MD"

    # 加入 WAF 規則建議
    cat >> "$OUTPUT_MD" << 'EOF'

---

## 🛡️ WAF 規則建議

根據以上分析,建議建立以下 WAF 自訂規則:

### 1. 敏感檔案存取攻擊

阻擋嘗試存取敏感檔案的請求:

```
# 阻擋 .git, .env, .config 等敏感檔案
(http.request.uri.path contains "/.git/") or
(http.request.uri.path contains "/.env") or
(http.request.uri.path contains "/.config") or
(http.request.uri.path contains ".sql") or
(http.request.uri.path contains ".bak") or
(http.request.uri.path contains ".old") or
(http.request.uri.path contains ".log")
```

### 2. PHP/WordPress 探測攻擊

```
# 阻擋 PHP 相關探測
(http.request.uri.path contains "/phpinfo") or
(http.request.uri.path contains "/wp-admin") or
(http.request.uri.path contains "/wp-includes") or
(http.request.uri.path contains "/wp-content") or
(http.request.uri.path contains "/xmlrpc.php") or
(http.request.uri.path contains "/wordpress")
```

### 3. 目錄遍歷攻擊

```
# 阻擋目錄遍歷嘗試
(http.request.uri.path contains "../") or
(http.request.uri.path contains "%2e%2e") or
(http.request.uri.path contains "/etc/passwd") or
(http.request.uri.path contains "/proc/self")
```

### 4. 常見漏洞掃描

```
# 阻擋常見的漏洞掃描工具
(http.request.uri.path contains "/debug/default/view") or
(http.request.uri.path contains "/actuator") or
(http.request.uri.path contains "/console") or
(http.request.uri.path contains "/manager") or
(http.user_agent contains "sqlmap") or
(http.user_agent contains "nikto") or
(http.user_agent contains "nmap")
```

### 5. 通配符路徑攻擊

```
# 阻擋對根路徑的通配符請求
(http.request.uri.path eq "/*") or
(http.request.method eq "HEAD" and http.request.uri.path eq "/*")
```

---

## 🔍 詳細攻擊模式範例

### 敏感檔案探測
- `/.git/config` - Git 設定檔洩漏
- `/.env` - 環境變數檔案洩漏
- `/api/.env` - API 環境變數
- `/config.json` - 設定檔洩漏
- `/.aws/credentials` - AWS 憑證洩漏

### PHP/WordPress 攻擊
- `/phpinfo.php` - PHP 資訊洩漏
- `/wp-includes/wlwmanifest.xml` - WordPress 探測
- `/xmlrpc.php` - WordPress XML-RPC 攻擊
- `/wp-admin/` - WordPress 後台暴力破解

### 目錄遍歷
- `/../../../etc/passwd` - Linux 系統檔案存取
- `/../../windows/win.ini` - Windows 系統檔案存取
- `/%2e%2e/%2e%2e/etc/shadow` - URL 編碼的目錄遍歷

### API 探測
- `/api/v1/users` - 未授權 API 存取
- `/graphql` - GraphQL endpoint 探測
- `/swagger.json` - API 文件洩漏
- `/api/swagger-ui.html` - Swagger UI 洩漏

### 後台探測
- `/admin` - 管理後台探測
- `/manager/html` - Tomcat Manager
- `/console` - 各種 Console 介面
- `/actuator` - Spring Boot Actuator

---

## ✅ 建議措施

1. **立即實施 WAF 規則**
   - 將上述規則套用到 Cloudflare WAF 或其他 WAF 服務
   - 建議先設定為 "Log" 模式觀察一段時間
   - 確認無誤判後再改為 "Block" 模式

2. **監控通配符請求**
   - 特別注意 `/*` 路徑的請求
   - 分析是否有合法的業務需求
   - 考慮是否需要完全阻擋

3. **加強日誌監控**
   - 設定告警規則,當攻擊次數異常增加時發送通知
   - 持續追蹤這些攻擊模式的變化
   - 定期檢視 Sentry 錯誤日誌

4. **定期更新規則**
   - 建議每月執行此腳本更新分析
   - 檢視新的攻擊模式並更新 WAF 規則
   - 移除已經無效的舊規則

5. **實施速率限制**
   - 對同一 IP 位址的重複惡意請求實施速率限制
   - 建議: 10 次/分鐘,超過則封鎖 1 小時
   - 可針對不同攻擊類型設定不同的限制

6. **考慮實施 IP 黑名單**
   - 對重複攻擊的 IP 位址建立黑名單
   - 可整合 threat intelligence feeds
   - 定期更新黑名單

---

## 📁 資料檔案

- **完整資料 CSV**: `malicious_requests_100_failure.csv`
- **分析報告**: `malicious_requests_analysis.md`

---

## 🔄 如何重新產生此報告

執行以下命令:

\`\`\`bash
cd /home/debian/service/sentry
./export_malicious_requests.sh
\`\`\`

或設定 cron job 定期執行:

\`\`\`bash
# 每週一早上 2:00 執行
0 2 * * 1 cd /home/debian/service/sentry && ./export_malicious_requests.sh
\`\`\`

---

**注意**: 此報告僅包含 failure rate 100% 的請求。如需分析其他失敗率的請求,請修改 SQL 查詢條件。
EOF

    print_info "報告產生完成 ✓"
    print_info "  檔案: $OUTPUT_MD"
}

# 顯示摘要
show_summary() {
    print_header "執行摘要"

    echo ""
    print_info "產生的檔案:"
    echo "  📄 ${OUTPUT_CSV}"
    echo "  📊 ${OUTPUT_MD}"
    echo ""

    print_info "檔案大小:"
    ls -lh "$OUTPUT_CSV" "$OUTPUT_MD" | awk '{printf "  %s: %s\n", $9, $5}'
    echo ""

    print_info "下一步建議:"
    echo "  1. 查看分析報告: cat ${OUTPUT_MD}"
    echo "  2. 檢視完整資料: less ${OUTPUT_CSV}"
    echo "  3. 根據報告設定 WAF 規則"
    echo ""

    print_info "完成! 🎉"
}

# =============================================================================
# 主程式
# =============================================================================

main() {
    clear
    print_header "Sentry 惡意請求匯出分析腳本"
    echo ""

    check_services
    echo ""

    export_data
    echo ""

    generate_report
    echo ""

    show_summary
}

# 執行主程式
main "$@"
