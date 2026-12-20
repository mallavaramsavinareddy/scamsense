import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Persistent storage for real ScamSense analysis results.
 *
 * Security & privacy practices:
 * - Uses parameterized SQLite PreparedStatements (zero SQL injection) when `sqlite-jdbc` is on the classpath.
 * - Falls back seamlessly to an atomic local JSONL store when running with zero external JARs.
 * - Redacts sensitive user data (OTPs, PAN/Aadhaar, Luhn-valid cards, secret query params) before writing.
 * - Enforces a bounded retention cap (`HISTORY_MAX_RECORDS`).
 * - Stores no unnecessary PII (no IP addresses, user agents, cookies, or API keys).
 */
public class AnalysisStore {
    private static final int MAX_INPUT_PREVIEW_CHARS = 1000;

    private final AppConfig config;
    private final boolean sqliteEnabled;
    private final String jdbcUrl;
    private final Path jsonlPath;
    private final List<AnalysisRecord> memoryMirror = new ArrayList<>();
    private final Object lock = new Object();

    public static final class AnalysisRecord {
        public final String id;
        public final String targetType; // "url" or "message"
        public final String submittedInput; // redacted & truncated
        public final String classification; // Safe, Suspicious, Malicious, Inconclusive
        public final int riskScore;
        public final String confidence;
        public final List<String> reasons;
        public final List<String> sourcesConsulted;
        public final String threatIntelSummary;
        public final String detailsJson; // compact JSON of full analysis metadata
        public final String createdAt;

        public AnalysisRecord(
            String id, String targetType, String submittedInput, String classification,
            int riskScore, String confidence, List<String> reasons,
            List<String> sourcesConsulted, String threatIntelSummary,
            String detailsJson, String createdAt
        ) {
            this.id = id;
            this.targetType = targetType;
            this.submittedInput = submittedInput;
            this.classification = classification;
            this.riskScore = riskScore;
            this.confidence = confidence;
            this.reasons = reasons == null ? List.of() : reasons;
            this.sourcesConsulted = sourcesConsulted == null ? List.of() : sourcesConsulted;
            this.threatIntelSummary = threatIntelSummary == null ? "" : threatIntelSummary;
            this.detailsJson = detailsJson == null ? "{}" : detailsJson;
            this.createdAt = createdAt;
        }

        public String toJson(boolean includeDetails) {
            StringBuilder sb = new StringBuilder("{");
            sb.append("\"id\":").append(JsonLoader.quote(id)).append(",");
            sb.append("\"targetType\":").append(JsonLoader.quote(targetType)).append(",");
            sb.append("\"submittedInput\":").append(JsonLoader.quote(submittedInput)).append(",");
            sb.append("\"classification\":").append(JsonLoader.quote(classification)).append(",");
            sb.append("\"riskScore\":").append(riskScore).append(",");
            sb.append("\"confidence\":").append(JsonLoader.quote(confidence)).append(",");
            sb.append("\"reasons\":").append(JsonLoader.toJsonStringArray(reasons)).append(",");
            sb.append("\"sourcesConsulted\":").append(JsonLoader.toJsonStringArray(sourcesConsulted)).append(",");
            sb.append("\"threatIntelSummary\":").append(JsonLoader.quote(threatIntelSummary)).append(",");
            sb.append("\"createdAt\":").append(JsonLoader.quote(createdAt));
            if (includeDetails) {
                sb.append(",\"details\":").append(safeJsonObject(detailsJson));
            }
            sb.append("}");
            return sb.toString();
        }

        private static String safeJsonObject(String raw) {
            if (raw == null || raw.trim().isEmpty()) return "{}";
            String trimmed = raw.trim();
            try {
                JsonLoader.parse(trimmed);
                return trimmed;
            } catch (Exception ex) {
                return "{}";
            }
        }
    }

    public AnalysisStore(AppConfig config) {
        this.config = config;
        this.jsonlPath = config.getHistoryFallbackPath();
        this.jdbcUrl = "jdbc:sqlite:" + config.getDbPath().toAbsolutePath();

        boolean useSqlite = false;
        try {
            Class.forName("org.sqlite.JDBC");
            Files.createDirectories(config.getDbPath().getParent());
            initSqliteSchema();
            useSqlite = true;
            AppLogger.info("AnalysisStore initialized with SQLite database: " + config.getDbPath().getFileName());
        } catch (ClassNotFoundException ex) {
            AppLogger.info("sqlite-jdbc not on classpath; using atomic JSONL persistence at " + jsonlPath.getFileName());
        } catch (Exception ex) {
            AppLogger.warn("SQLite init failed (" + ex.getClass().getSimpleName() + "); falling back to JSONL persistence.");
        }
        this.sqliteEnabled = useSqlite;

        if (!this.sqliteEnabled) {
            loadJsonl();
        }
    }

    private void initSqliteSchema() throws SQLException {
        try (Connection conn = openConn(); Statement stmt = conn.createStatement()) {
            stmt.execute("PRAGMA journal_mode=WAL;");
            stmt.execute("PRAGMA busy_timeout=3000;");
            stmt.execute(
                "CREATE TABLE IF NOT EXISTS analyses ("
                + "id TEXT PRIMARY KEY, "
                + "target_type TEXT NOT NULL CHECK(target_type IN ('url','message')), "
                + "submitted_input TEXT NOT NULL, "
                + "classification TEXT NOT NULL CHECK(classification IN ('Safe','Suspicious','Malicious','Inconclusive')), "
                + "risk_score INTEGER NOT NULL CHECK(risk_score >= 0 AND risk_score <= 100), "
                + "confidence TEXT NOT NULL, "
                + "reasons_json TEXT NOT NULL, "
                + "sources_json TEXT NOT NULL, "
                + "threat_intel_summary TEXT NOT NULL, "
                + "details_json TEXT NOT NULL, "
                + "created_at TEXT NOT NULL"
                + ");"
            );
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at DESC);");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_analyses_type ON analyses(target_type);");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_analyses_class ON analyses(classification);");
        }
    }

    private Connection openConn() throws SQLException {
        return DriverManager.getConnection(jdbcUrl);
    }

    public String getBackendName() {
        return sqliteEnabled ? "sqlite" : "jsonl";
    }

    public AnalysisRecord save(
        String targetType,
        String rawInput,
        RiskAssessmentEngine.Assessment assessment,
        String threatIntelSummary,
        String detailsJson
    ) {
        String safeInput = sanitizeForStorage(targetType, rawInput);
        String id = UUID.randomUUID().toString();
        String createdAt = assessment.timestamp == null || assessment.timestamp.isEmpty()
            ? Instant.now().toString()
            : assessment.timestamp;

        AnalysisRecord rec = new AnalysisRecord(
            id,
            "url".equals(targetType) ? "url" : "message",
            safeInput,
            assessment.classification,
            assessment.riskScore,
            assessment.confidence,
            assessment.reasons,
            assessment.sourcesConsulted,
            threatIntelSummary,
            detailsJson,
            createdAt
        );

        synchronized (lock) {
            if (sqliteEnabled) {
                saveSqlite(rec);
            } else {
                memoryMirror.add(0, rec);
                enforceCapLocked();
                persistJsonlLocked();
            }
        }
        return rec;
    }

    private void saveSqlite(AnalysisRecord rec) {
        String sql = "INSERT INTO analyses "
            + "(id, target_type, submitted_input, classification, risk_score, confidence, reasons_json, sources_json, threat_intel_summary, details_json, created_at) "
            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = openConn(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, rec.id);
            ps.setString(2, rec.targetType);
            ps.setString(3, rec.submittedInput);
            ps.setString(4, rec.classification);
            ps.setInt(5, rec.riskScore);
            ps.setString(6, rec.confidence);
            ps.setString(7, JsonLoader.toJsonStringArray(rec.reasons));
            ps.setString(8, JsonLoader.toJsonStringArray(rec.sourcesConsulted));
            ps.setString(9, rec.threatIntelSummary);
            ps.setString(10, rec.detailsJson);
            ps.setString(11, rec.createdAt);
            ps.executeUpdate();
            pruneSqlite(conn);
        } catch (SQLException ex) {
            AppLogger.error("Failed saving analysis to SQLite", ex);
        }
    }

    private void pruneSqlite(Connection conn) {
        String sql = "DELETE FROM analyses WHERE id NOT IN (SELECT id FROM analyses ORDER BY created_at DESC LIMIT ?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, config.getHistoryMaxRecords());
            ps.executeUpdate();
        } catch (SQLException ignored) {
        }
    }

    public List<AnalysisRecord> list(int offset, int limit, String typeFilter, String classFilter) {
        int safeOffset = Math.max(0, offset);
        int safeLimit = Math.max(1, Math.min(200, limit));
        String tFilter = typeFilter == null ? "" : typeFilter.trim().toLowerCase(Locale.ROOT);
        String cFilter = classFilter == null ? "" : classFilter.trim();

        synchronized (lock) {
            if (sqliteEnabled) {
                return listSqlite(safeOffset, safeLimit, tFilter, cFilter);
            }
            List<AnalysisRecord> filtered = new ArrayList<>();
            for (AnalysisRecord r : memoryMirror) {
                if (!tFilter.isEmpty() && !r.targetType.equalsIgnoreCase(tFilter)) continue;
                if (!cFilter.isEmpty() && !r.classification.equalsIgnoreCase(cFilter)) continue;
                filtered.add(r);
            }
            if (safeOffset >= filtered.size()) return Collections.emptyList();
            return new ArrayList<>(filtered.subList(safeOffset, Math.min(filtered.size(), safeOffset + safeLimit)));
        }
    }

    private List<AnalysisRecord> listSqlite(int offset, int limit, String typeFilter, String classFilter) {
        List<AnalysisRecord> out = new ArrayList<>();
        StringBuilder sql = new StringBuilder(
            "SELECT id, target_type, submitted_input, classification, risk_score, confidence, reasons_json, sources_json, threat_intel_summary, details_json, created_at FROM analyses WHERE 1=1"
        );
        List<Object> params = new ArrayList<>();
        if (!typeFilter.isEmpty()) {
            sql.append(" AND target_type = ?");
            params.add(typeFilter);
        }
        if (!classFilter.isEmpty()) {
            sql.append(" AND LOWER(classification) = LOWER(?)");
            params.add(classFilter);
        }
        sql.append(" ORDER BY created_at DESC LIMIT ? OFFSET ?");
        params.add(limit);
        params.add(offset);

        try (Connection conn = openConn(); PreparedStatement ps = conn.prepareStatement(sql.toString())) {
            for (int i = 0; i < params.size(); i++) {
                Object p = params.get(i);
                if (p instanceof Integer iv) ps.setInt(i + 1, iv);
                else ps.setString(i + 1, String.valueOf(p));
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(rowToRecord(rs));
                }
            }
        } catch (SQLException ex) {
            AppLogger.error("Failed querying SQLite history", ex);
        }
        return out;
    }

    public AnalysisRecord getById(String id) {
        if (id == null || id.trim().isEmpty()) return null;
        synchronized (lock) {
            if (sqliteEnabled) {
                String sql = "SELECT id, target_type, submitted_input, classification, risk_score, confidence, reasons_json, sources_json, threat_intel_summary, details_json, created_at FROM analyses WHERE id = ?";
                try (Connection conn = openConn(); PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setString(1, id.trim());
                    try (ResultSet rs = ps.executeQuery()) {
                        if (rs.next()) return rowToRecord(rs);
                    }
                } catch (SQLException ex) {
                    AppLogger.error("Failed reading SQLite record", ex);
                }
                return null;
            }
            for (AnalysisRecord r : memoryMirror) {
                if (r.id.equals(id.trim())) return r;
            }
            return null;
        }
    }

    public boolean deleteById(String id) {
        if (id == null || id.trim().isEmpty()) return false;
        synchronized (lock) {
            if (sqliteEnabled) {
                try (Connection conn = openConn(); PreparedStatement ps = conn.prepareStatement("DELETE FROM analyses WHERE id = ?")) {
                    ps.setString(1, id.trim());
                    return ps.executeUpdate() > 0;
                } catch (SQLException ex) {
                    AppLogger.error("Failed deleting SQLite record", ex);
                    return false;
                }
            }
            boolean removed = memoryMirror.removeIf(r -> r.id.equals(id.trim()));
            if (removed) persistJsonlLocked();
            return removed;
        }
    }

    public int clearAll() {
        synchronized (lock) {
            if (sqliteEnabled) {
                try (Connection conn = openConn(); Statement stmt = conn.createStatement()) {
                    return stmt.executeUpdate("DELETE FROM analyses");
                } catch (SQLException ex) {
                    AppLogger.error("Failed clearing SQLite history", ex);
                    return 0;
                }
            }
            int count = memoryMirror.size();
            memoryMirror.clear();
            persistJsonlLocked();
            return count;
        }
    }

    public int count(String typeFilter, String classFilter) {
        String tFilter = typeFilter == null ? "" : typeFilter.trim().toLowerCase(Locale.ROOT);
        String cFilter = classFilter == null ? "" : classFilter.trim();
        synchronized (lock) {
            if (sqliteEnabled) {
                StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM analyses WHERE 1=1");
                List<String> params = new ArrayList<>();
                if (!tFilter.isEmpty()) { sql.append(" AND target_type = ?"); params.add(tFilter); }
                if (!cFilter.isEmpty()) { sql.append(" AND LOWER(classification) = LOWER(?)"); params.add(cFilter); }
                try (Connection conn = openConn(); PreparedStatement ps = conn.prepareStatement(sql.toString())) {
                    for (int i = 0; i < params.size(); i++) ps.setString(i + 1, params.get(i));
                    try (ResultSet rs = ps.executeQuery()) {
                        return rs.next() ? rs.getInt(1) : 0;
                    }
                } catch (SQLException ex) {
                    AppLogger.error("Failed counting SQLite records", ex);
                    return 0;
                }
            }
            int n = 0;
            for (AnalysisRecord r : memoryMirror) {
                if (!tFilter.isEmpty() && !r.targetType.equalsIgnoreCase(tFilter)) continue;
                if (!cFilter.isEmpty() && !r.classification.equalsIgnoreCase(cFilter)) continue;
                n++;
            }
            return n;
        }
    }

    public String statsJson() {
        synchronized (lock) {
            int total = 0, safe = 0, suspicious = 0, malicious = 0, inconclusive = 0, urls = 0, msgs = 0;
            if (sqliteEnabled) {
                try (Connection conn = openConn(); Statement stmt = conn.createStatement();
                     ResultSet rs = stmt.executeQuery("SELECT target_type, classification, COUNT(*) FROM analyses GROUP BY target_type, classification")) {
                    while (rs.next()) {
                        String type = rs.getString(1);
                        String cls = rs.getString(2);
                        int c = rs.getInt(3);
                        total += c;
                        if ("url".equals(type)) urls += c; else msgs += c;
                        switch (cls) {
                            case "Safe" -> safe += c;
                            case "Suspicious" -> suspicious += c;
                            case "Malicious" -> malicious += c;
                            default -> inconclusive += c;
                        }
                    }
                } catch (SQLException ex) {
                    AppLogger.error("Failed reading SQLite stats", ex);
                }
            } else {
                for (AnalysisRecord r : memoryMirror) {
                    total++;
                    if ("url".equals(r.targetType)) urls++; else msgs++;
                    switch (r.classification) {
                        case "Safe" -> safe++;
                        case "Suspicious" -> suspicious++;
                        case "Malicious" -> malicious++;
                        default -> inconclusive++;
                    }
                }
            }
            return "{"
                + "\"storageEngine\":" + JsonLoader.quote(getBackendName()) + ","
                + "\"total\":" + total + ","
                + "\"urlScans\":" + urls + ","
                + "\"messageScans\":" + msgs + ","
                + "\"safe\":" + safe + ","
                + "\"suspicious\":" + suspicious + ","
                + "\"malicious\":" + malicious + ","
                + "\"inconclusive\":" + inconclusive + ","
                + "\"redactionEnabled\":" + config.isRedactSensitiveData()
                + "}";
        }
    }

    private String sanitizeForStorage(String targetType, String rawInput) {
        if (rawInput == null) return "";
        String value = config.isRedactSensitiveData()
            ? ("url".equals(targetType)
                ? DataRedactor.redactUrlForStorage(rawInput)
                : DataRedactor.redactMessageForStorage(rawInput))
            : DataRedactor.redactSecrets(rawInput);
        return DataRedactor.truncate(value, MAX_INPUT_PREVIEW_CHARS);
    }

    private AnalysisRecord rowToRecord(ResultSet rs) throws SQLException {
        return new AnalysisRecord(
            rs.getString("id"),
            rs.getString("target_type"),
            rs.getString("submitted_input"),
            rs.getString("classification"),
            rs.getInt("risk_score"),
            rs.getString("confidence"),
            parseStringArray(rs.getString("reasons_json")),
            parseStringArray(rs.getString("sources_json")),
            rs.getString("threat_intel_summary"),
            rs.getString("details_json"),
            rs.getString("created_at")
        );
    }

    private void loadJsonl() {
        if (!Files.exists(jsonlPath)) return;
        try {
            List<String> lines = Files.readAllLines(jsonlPath, StandardCharsets.UTF_8);
            for (String line : lines) {
                if (line.trim().isEmpty()) continue;
                try {
                    Map<String, Object> obj = JsonLoader.parseObject(line);
                    AnalysisRecord rec = new AnalysisRecord(
                        str(obj.get("id")),
                        str(obj.get("targetType")),
                        str(obj.get("submittedInput")),
                        str(obj.get("classification")),
                        toInt(obj.get("riskScore")),
                        str(obj.get("confidence")),
                        toStringList(obj.get("reasons")),
                        toStringList(obj.get("sourcesConsulted")),
                        str(obj.get("threatIntelSummary")),
                        str(obj.get("detailsJson")),
                        str(obj.get("createdAt"))
                    );
                    if (!rec.id.isEmpty()) memoryMirror.add(rec);
                } catch (Exception ignored) {
                    // Skip corrupted line cleanly
                }
            }
            memoryMirror.sort(Comparator.comparing((AnalysisRecord r) -> r.createdAt).reversed());
            enforceCapLocked();
        } catch (IOException ex) {
            AppLogger.warn("Failed reading JSONL history file: " + ex.getClass().getSimpleName());
        }
    }

    private void enforceCapLocked() {
        int cap = config.getHistoryMaxRecords();
        while (memoryMirror.size() > cap) {
            memoryMirror.remove(memoryMirror.size() - 1);
        }
    }

    private void persistJsonlLocked() {
        try {
            Files.createDirectories(jsonlPath.getParent());
            Path tmp = jsonlPath.resolveSibling(jsonlPath.getFileName().toString() + ".tmp");
            StringBuilder sb = new StringBuilder();
            for (AnalysisRecord r : memoryMirror) {
                sb.append("{")
                    .append("\"id\":").append(JsonLoader.quote(r.id)).append(",")
                    .append("\"targetType\":").append(JsonLoader.quote(r.targetType)).append(",")
                    .append("\"submittedInput\":").append(JsonLoader.quote(r.submittedInput)).append(",")
                    .append("\"classification\":").append(JsonLoader.quote(r.classification)).append(",")
                    .append("\"riskScore\":").append(r.riskScore).append(",")
                    .append("\"confidence\":").append(JsonLoader.quote(r.confidence)).append(",")
                    .append("\"reasons\":").append(JsonLoader.toJsonStringArray(r.reasons)).append(",")
                    .append("\"sourcesConsulted\":").append(JsonLoader.toJsonStringArray(r.sourcesConsulted)).append(",")
                    .append("\"threatIntelSummary\":").append(JsonLoader.quote(r.threatIntelSummary)).append(",")
                    .append("\"detailsJson\":").append(JsonLoader.quote(r.detailsJson)).append(",")
                    .append("\"createdAt\":").append(JsonLoader.quote(r.createdAt))
                    .append("}\n");
            }
            Files.writeString(tmp, sb.toString(), StandardCharsets.UTF_8);
            try {
                Files.move(tmp, jsonlPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException ex) {
                Files.move(tmp, jsonlPath, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ex) {
            AppLogger.error("Failed persisting JSONL history", ex);
        }
    }

    private static List<String> parseStringArray(String json) {
        if (json == null || json.trim().isEmpty()) return List.of();
        try {
            Object parsed = JsonLoader.parse(json);
            return toStringList(parsed);
        } catch (Exception ex) {
            return List.of();
        }
    }

    private static List<String> toStringList(Object val) {
        if (!(val instanceof List<?> list)) return List.of();
        List<String> out = new ArrayList<>();
        for (Object item : list) {
            if (item != null) out.add(String.valueOf(item));
        }
        return out;
    }

    private static String str(Object val) {
        return val == null ? "" : String.valueOf(val);
    }

    private static int toInt(Object val) {
        if (val instanceof Number n) return n.intValue();
        try { return val == null ? 0 : Integer.parseInt(String.valueOf(val)); }
        catch (NumberFormatException ex) { return 0; }
    }
}
