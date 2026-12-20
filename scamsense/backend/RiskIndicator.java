/**
 * Explainable risk indicator produced by any ScamSense analyzer
 * (URL lexical, domain/DNS/TLS, threat intelligence, NLP/ML, or Trie pattern matcher).
 */
public class RiskIndicator {
    public static final String SEV_INFO = "info";
    public static final String SEV_LOW = "low";
    public static final String SEV_MEDIUM = "medium";
    public static final String SEV_HIGH = "high";
    public static final String SEV_CRITICAL = "critical";

    private final String id;
    private final String category;
    private final String severity;
    private final String title;
    private final String detail;
    private final int weight;
    private final String source;

    public RiskIndicator(
        String id,
        String category,
        String severity,
        String title,
        String detail,
        int weight,
        String source
    ) {
        this.id = id == null ? "" : id;
        this.category = category == null ? "general" : category;
        this.severity = severity == null ? SEV_INFO : severity;
        this.title = title == null ? "" : title;
        this.detail = detail == null ? "" : detail;
        this.weight = weight;
        this.source = source == null ? "ScamSense" : source;
    }

    public String getId() { return id; }
    public String getCategory() { return category; }
    public String getSeverity() { return severity; }
    public String getTitle() { return title; }
    public String getDetail() { return detail; }
    public int getWeight() { return weight; }
    public String getSource() { return source; }

    public String toJson() {
        return "{"
            + "\"id\":" + JsonLoader.quote(id) + ","
            + "\"category\":" + JsonLoader.quote(category) + ","
            + "\"severity\":" + JsonLoader.quote(severity) + ","
            + "\"title\":" + JsonLoader.quote(title) + ","
            + "\"detail\":" + JsonLoader.quote(detail) + ","
            + "\"weight\":" + weight + ","
            + "\"source\":" + JsonLoader.quote(source)
            + "}";
    }
}
