import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Data model representing one known scam pattern.
 *
 * Adapted from SearchSmartJava.Product:
 * - Product.name     -> ScamPattern.phrase
 * - Product.id       -> ScamPattern.id
 * - Product.category -> ScamPattern.category
 * - Product.frequency-> ScamPattern.frequency
 * - Added cybersecurity awareness fields: description, warningSigns, safetyAdvice.
 */
public class ScamPattern {
    private final int id;
    private final String phrase;
    private final String category;
    private final String description;
    private final List<String> warningSigns;
    private final List<String> safetyAdvice;
    private double frequency;

    public ScamPattern(
        int id,
        String phrase,
        String category,
        String description,
        List<String> warningSigns,
        List<String> safetyAdvice,
        double frequency
    ) {
        this.id = id;
        this.phrase = phrase == null ? "" : phrase.trim();
        this.category = category == null ? "Uncategorized" : category.trim();
        this.description = description == null ? "" : description.trim();
        this.warningSigns = warningSigns == null
            ? new ArrayList<>()
            : new ArrayList<>(warningSigns);
        this.safetyAdvice = safetyAdvice == null
            ? new ArrayList<>()
            : new ArrayList<>(safetyAdvice);
        this.frequency = frequency;
    }

    public int getId() {
        return id;
    }

    public String getPhrase() {
        return phrase;
    }

    public String getCategory() {
        return category;
    }

    public String getDescription() {
        return description;
    }

    public List<String> getWarningSigns() {
        return Collections.unmodifiableList(warningSigns);
    }

    public List<String> getSafetyAdvice() {
        return Collections.unmodifiableList(safetyAdvice);
    }

    public double getFrequency() {
        return frequency;
    }

    public void incrementFrequency() {
        this.frequency++;
    }

    @Override
    public String toString() {
        return id + " | [" + category + "] " + phrase + " | frequency=" + frequency;
    }
}
