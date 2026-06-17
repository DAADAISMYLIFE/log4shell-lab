package com.lab;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

class IOUtil {
    static String readAll(InputStream is) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] tmp = new byte[4096];
        int n;
        while ((n = is.read(tmp)) != -1) buf.write(tmp, 0, n);
        return buf.toString("UTF-8");
    }
}

public class VulnerableLogServer {

    static final Logger logger = LogManager.getLogger(VulnerableLogServer.class);
    private static final int PORT  = 8080;
    static final String DB_PATH    = "/data/logs.db";

    static final Pattern NGINX = Pattern.compile(
        "^(\\S+) \\S+ \\S+ \\[([^\\]]+)\\] \"(\\S+) (\\S+) [^\"]+\" (\\d+) (\\d+|-) \"([^\"]*)\" \"([^\"]*)\"$"
    );

    public static void main(String[] args) throws Exception {
        Database.init();

        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        server.createContext("/logs",      new LogReceiver());
        server.createContext("/api/stats", new StatsApi());
        server.createContext("/api/logs",  new LogsApi());
        server.createContext("/dashboard", new Dashboard());
        server.createContext("/",          new Root());
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();

        System.out.println("=== Log4Shell Lab Server ===");
        System.out.println("Port   : " + PORT);
        System.out.println("DB     : " + DB_PATH);
        System.out.println("Rows   : " + Database.count() + "  (시작 시점 DB 상태)");
        System.out.println("Log4j2 : 2.14.1 (CVE-2021-44228 취약)");
    }

    // ── DB ───────────────────────────────────────────────────────────────

    static class Database {
        private static Connection conn;

        static synchronized void init() throws SQLException {
            new File("/data").mkdirs();
            conn = DriverManager.getConnection("jdbc:sqlite:" + DB_PATH);
            conn.createStatement().execute(
                "CREATE TABLE IF NOT EXISTS logs (" +
                "  id      INTEGER PRIMARY KEY AUTOINCREMENT," +
                "  ts      TEXT," +
                "  ip      TEXT," +
                "  method  TEXT," +
                "  path    TEXT," +
                "  status  TEXT," +
                "  ua      TEXT," +
                "  referer TEXT," +
                "  raw     TEXT" +
                ")"
            );
        }

        static synchronized long count() {
            try {
                ResultSet rs = conn.createStatement().executeQuery("SELECT COUNT(*) FROM logs");
                return rs.next() ? rs.getLong(1) : 0;
            } catch (SQLException e) { return -1; }
        }

        static synchronized void insert(LogEntry e) {
            try {
                PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO logs(ts,ip,method,path,status,ua,referer,raw) VALUES(?,?,?,?,?,?,?,?)"
                );
                ps.setString(1, e.ts);
                ps.setString(2, e.ip);
                ps.setString(3, e.method);
                ps.setString(4, e.path);
                ps.setString(5, e.status);
                ps.setString(6, e.ua);
                ps.setString(7, e.referer);
                ps.setString(8, e.raw);
                ps.executeUpdate();
            } catch (SQLException ex) {
                System.err.println("[DB] insert error: " + ex.getMessage());
            }
        }

        static synchronized List<LogEntry> recent(int limit) {
            List<LogEntry> list = new ArrayList<>();
            try {
                PreparedStatement ps = conn.prepareStatement(
                    "SELECT ts,ip,method,path,status,ua,referer FROM logs ORDER BY id DESC LIMIT ?"
                );
                ps.setInt(1, limit);
                ResultSet rs = ps.executeQuery();
                while (rs.next()) {
                    list.add(new LogEntry(
                        rs.getString("ts"),    rs.getString("ip"),
                        rs.getString("method"),rs.getString("path"),
                        rs.getString("status"),rs.getString("ua"),
                        rs.getString("referer"), null
                    ));
                }
            } catch (SQLException ex) {
                System.err.println("[DB] recent error: " + ex.getMessage());
            }
            return list;
        }

        static synchronized Map<String, Object> stats() {
            Map<String, Object> r = new LinkedHashMap<>();
            try {
                ResultSet rs;

                rs = conn.createStatement().executeQuery("SELECT COUNT(*) FROM logs");
                r.put("total", rs.next() ? rs.getLong(1) : 0L);

                rs = conn.createStatement().executeQuery("SELECT status,COUNT(*) c FROM logs GROUP BY status");
                Map<String, Long> st = new LinkedHashMap<>();
                while (rs.next()) { String k = rs.getString(1); if (k != null) st.put(k, rs.getLong(2)); }
                r.put("status", st);

                rs = conn.createStatement().executeQuery("SELECT method,COUNT(*) c FROM logs GROUP BY method");
                Map<String, Long> mt = new LinkedHashMap<>();
                while (rs.next()) { String k = rs.getString(1); if (k != null) mt.put(k, rs.getLong(2)); }
                r.put("method", mt);

                rs = conn.createStatement().executeQuery(
                    "SELECT path,COUNT(*) c FROM logs GROUP BY path ORDER BY c DESC LIMIT 10"
                );
                List<Map<String, Object>> paths = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> p = new LinkedHashMap<>();
                    p.put("path", rs.getString(1));
                    p.put("count", rs.getLong(2));
                    paths.add(p);
                }
                r.put("top_paths", paths);

            } catch (SQLException ex) {
                System.err.println("[DB] stats error: " + ex.getMessage());
            }
            return r;
        }
    }

    // ── 로그 수신 (취약 포인트) ───────────────────────────────────────────

    static class LogReceiver implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                send(ex, 405, "{\"error\":\"POST only\"}");
                return;
            }
            String body;
            try (InputStream is = ex.getRequestBody()) {
                body = IOUtil.readAll(is).trim();
            }
            if (body.isEmpty()) { send(ex, 400, "{\"error\":\"empty\"}"); return; }

            String ct = ex.getRequestHeaders().getFirst("Content-Type");
            if (ct != null && ct.contains("application/json")) {
                processJson(body);
            } else {
                processText(body);
            }
            send(ex, 200, "{\"status\":\"ok\"}");
        }

        private void processText(String body) {
            for (String line : body.split("\n")) {
                line = line.trim();
                if (line.isEmpty()) continue;

                // *** CVE-2021-44228 취약 포인트: logger.info("{}", userInput) ***
                logger.info("[access] {}", line);

                Matcher m = NGINX.matcher(line);
                LogEntry e;
                if (m.matches()) {
                    e = new LogEntry(m.group(2), m.group(1), m.group(3), m.group(4),
                                     m.group(5), m.group(8), m.group(7), line);
                } else {
                    e = new LogEntry(Instant.now().toString(), null, null, null, null, null, null, line);
                }
                Database.insert(e);
            }
        }

        private void processJson(String body) {
            String ua      = field(body, "ua");
            String referer = field(body, "referer");
            // *** CVE-2021-44228 취약 포인트 ***
            if (ua      != null) logger.info("[ua] {}",      ua);
            if (referer != null) logger.info("[referer] {}", referer);

            Database.insert(new LogEntry(
                orNow(field(body, "time")),
                field(body, "ip"), field(body, "method"), field(body, "path"),
                field(body, "status"), ua, referer, body
            ));
        }

        private String orNow(String s) { return (s != null) ? s : Instant.now().toString(); }

        private String field(String json, String key) {
            String s = "\"" + key + "\"";
            int ki = json.indexOf(s);
            if (ki < 0) return null;
            int colon = json.indexOf(':', ki + s.length());
            if (colon < 0) return null;
            int start = colon + 1;
            while (start < json.length() && json.charAt(start) == ' ') start++;
            if (start >= json.length() || json.charAt(start) != '"') return null;
            int end = json.indexOf('"', start + 1);
            return end < 0 ? null : json.substring(start + 1, end);
        }
    }

    // ── API ──────────────────────────────────────────────────────────────

    static class StatsApi implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            Map<String, Object> s = Database.stats();
            StringBuilder sb = new StringBuilder();
            sb.append("{\"total\":").append(s.get("total"));
            sb.append(",\"status\":{"); appendMap(sb, (Map<String, Long>) s.get("status")); sb.append("}");
            sb.append(",\"method\":{"); appendMap(sb, (Map<String, Long>) s.get("method")); sb.append("}");
            sb.append(",\"top_paths\":[");
            List<Map<String, Object>> paths = (List<Map<String, Object>>) s.get("top_paths");
            for (int i = 0; i < paths.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append("{\"path\":\"").append(esc(str(paths.get(i).get("path"))))
                  .append("\",\"count\":").append(paths.get(i).get("count")).append("}");
            }
            sb.append("]}");
            send(ex, 200, sb.toString());
        }
        private void appendMap(StringBuilder sb, Map<String, Long> map) {
            if (map == null) return;
            boolean first = true;
            for (Map.Entry<String, Long> e : map.entrySet()) {
                if (!first) sb.append(",");
                sb.append("\"").append(esc(e.getKey())).append("\":").append(e.getValue());
                first = false;
            }
        }
    }

    static class LogsApi implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            int limit = 100;
            String q = ex.getRequestURI().getQuery();
            if (q != null) for (String p : q.split("&")) {
                String[] kv = p.split("=", 2);
                if (kv.length == 2 && "limit".equals(kv[0])) {
                    try { limit = Integer.parseInt(kv[1]); } catch (Exception ignored) {}
                }
            }
            List<LogEntry> rows = Database.recent(limit);
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < rows.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(rows.get(i).toJson());
            }
            sb.append("]");
            send(ex, 200, sb.toString());
        }
    }

    static class Dashboard implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            byte[] b = HTML.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        }
    }

    static class Root implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            ex.getResponseHeaders().set("Location", "/dashboard");
            ex.sendResponseHeaders(302, -1);
        }
    }

    // ── 유틸 ─────────────────────────────────────────────────────────────

    static void send(HttpExchange ex, int code, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    static String esc(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
    static String str(Object o) { return o == null ? "" : o.toString(); }

    // ── 데이터 클래스 ────────────────────────────────────────────────────

    static class LogEntry {
        final String ts, ip, method, path, status, ua, referer, raw;
        LogEntry(String ts, String ip, String method, String path,
                 String status, String ua, String referer, String raw) {
            this.ts = ts; this.ip = ip; this.method = method; this.path = path;
            this.status = status; this.ua = ua; this.referer = referer; this.raw = raw;
        }
        String toJson() {
            return "{\"ts\":\"" + esc(ts) + "\",\"ip\":\"" + esc(ip) +
                   "\",\"method\":\"" + esc(method) + "\",\"path\":\"" + esc(path) +
                   "\",\"status\":\"" + esc(status) + "\",\"ua\":\"" + esc(ua) +
                   "\",\"referer\":\"" + esc(referer) + "\"}";
        }
    }

    // ── 대시보드 HTML ────────────────────────────────────────────────────

    static final String HTML =
"<!DOCTYPE html><html lang='ko'><head>" +
"<meta charset='UTF-8'/><meta name='viewport' content='width=device-width,initial-scale=1'/>" +
"<title>WebLog Dashboard</title>" +
"<style>" +
"*{box-sizing:border-box;margin:0;padding:0}" +
"body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}" +
"header{background:#1e293b;padding:14px 24px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #334155}" +
"header h1{font-size:1.1rem;font-weight:600}" +
".badge{font-size:.68rem;padding:2px 8px;border-radius:9999px;margin-left:6px;font-weight:600}" +
".b-vuln{background:#dc2626;color:#fff}" +
".b-db{background:#16a34a;color:#fff}" +
".main{padding:20px;display:grid;gap:14px}" +
".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}" +
".card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:14px}" +
".card .lbl{font-size:.72rem;color:#94a3b8;margin-bottom:4px}" +
".card .val{font-size:1.7rem;font-weight:700}" +
".c-blue{color:#38bdf8}.c-green{color:#4ade80}.c-orange{color:#fb923c}.c-red{color:#f87171}" +
".panel{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:14px}" +
".panel h2{font-size:.78rem;font-weight:600;color:#94a3b8;text-transform:uppercase;letter-spacing:.05em;margin-bottom:10px}" +
".charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}" +
".bar-row{display:flex;align-items:center;gap:8px;margin-bottom:5px;font-size:.78rem}" +
".bar-lbl{width:70px;text-align:right;color:#cbd5e1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}" +
".bar-track{flex:1;height:12px;background:#0f172a;border-radius:3px;overflow:hidden}" +
".bar-fill{height:100%;border-radius:3px;transition:width .3s}" +
".bar-cnt{width:36px;text-align:right;color:#94a3b8}" +
"table{width:100%;border-collapse:collapse;font-size:.77rem}" +
"th{background:#0f172a;color:#64748b;text-align:left;padding:7px 9px;font-weight:500;position:sticky;top:0}" +
"td{padding:6px 9px;border-bottom:1px solid #1e293b;color:#cbd5e1;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}" +
"tr:hover td{background:#1a2540}" +
".s2{color:#4ade80}.s3{color:#60a5fa}.s4{color:#fb923c}.s5{color:#f87171}" +
".tbl-wrap{max-height:360px;overflow-y:auto;border-radius:6px;border:1px solid #334155}" +
".ts{font-size:.72rem;color:#64748b}" +
"</style></head><body>" +
"<header>" +
"  <div><b>WebLog Collector</b></div>" +
"  <span class='ts' id='ts'>--</span>" +
"</header>" +
"<div class='main'>" +
"  <div class='cards'>" +
"    <div class='card'><div class='lbl'>누적 로그</div><div class='val c-blue' id='c-total'>0</div></div>" +
"    <div class='card'><div class='lbl'>2xx 성공</div><div class='val c-green' id='c-2xx'>0</div></div>" +
"    <div class='card'><div class='lbl'>4xx 에러</div><div class='val c-orange' id='c-4xx'>0</div></div>" +
"    <div class='card'><div class='lbl'>5xx 에러</div><div class='val c-red' id='c-5xx'>0</div></div>" +
"  </div>" +
"  <div class='charts'>" +
"    <div class='panel'><h2>HTTP Method</h2><div id='chart-method'></div></div>" +
"    <div class='panel'><h2>Status Code</h2><div id='chart-status'></div></div>" +
"    <div class='panel'><h2>Top Paths</h2><div id='chart-paths'></div></div>" +
"  </div>" +
"  <div class='panel'>" +
"    <h2>최근 로그</h2>" +
"    <div class='tbl-wrap'><table><thead><tr>" +
"      <th>Time</th><th>IP</th><th>Method</th><th>Path</th><th>Status</th><th>User-Agent</th>" +
"    </tr></thead><tbody id='tbody'></tbody></table></div>" +
"  </div>" +
"</div>" +
"<script>" +
"function sc(s){if(!s)return '';const c=s[0];return c==='2'?'s2':c==='3'?'s3':c==='4'?'s4':c==='5'?'s5':''}" +
"function bars(id,data,color){" +
"  const el=document.getElementById(id);if(!el)return;" +
"  const max=Math.max(...Object.values(data),1);" +
"  el.innerHTML=Object.entries(data).sort((a,b)=>b[1]-a[1]).slice(0,8).map(([k,v])=>" +
"    `<div class='bar-row'><div class='bar-lbl' title='${k}'>${k}</div>" +
"    <div class='bar-track'><div class='bar-fill' style='width:${Math.round(v/max*100)}%;background:${color}'></div></div>" +
"    <div class='bar-cnt'>${v}</div></div>`).join('');}" +
"function sumPrefix(obj,p){return Object.entries(obj||{}).filter(([k])=>k.startsWith(p)).reduce((a,[,v])=>a+v,0);}" +
"async function refresh(){" +
"  try{" +
"    const[sr,lr]=await Promise.all([fetch('/api/stats'),fetch('/api/logs?limit=50')]);" +
"    const s=await sr.json(),logs=await lr.json();" +
"    document.getElementById('c-total').textContent=s.total;" +
"    document.getElementById('c-2xx').textContent=sumPrefix(s.status,'2');" +
"    document.getElementById('c-4xx').textContent=sumPrefix(s.status,'4');" +
"    document.getElementById('c-5xx').textContent=sumPrefix(s.status,'5');" +
"    bars('chart-method',s.method,'#38bdf8');" +
"    bars('chart-status',s.status,'#a78bfa');" +
"    const pm={};(s.top_paths||[]).forEach(p=>pm[p.path]=p.count);bars('chart-paths',pm,'#34d399');" +
"    const tb=document.getElementById('tbody');" +
"    tb.innerHTML=logs.map(l=>{" +
"      return `<tr>" +
"        <td>${(l.ts||'').substring(0,19)||'-'}</td>" +
"        <td>${l.ip||'-'}</td><td>${l.method||'-'}</td>" +
"        <td title='${l.path||''}'>${l.path||'-'}</td>" +
"        <td class='${sc(l.status)}'>${l.status||'-'}</td>" +
"        <td title='${l.ua||''}'>${l.ua||'-'}</td>" +
"      </tr>`;}).join('');" +
"    document.getElementById('ts').textContent='갱신: '+new Date().toLocaleTimeString();" +
"  }catch(e){console.error(e);}" +
"}" +
"refresh();setInterval(refresh,3000);" +
"</script></body></html>";
}
