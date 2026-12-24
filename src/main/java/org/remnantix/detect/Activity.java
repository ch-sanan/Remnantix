package org.remnantix.detect;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.remnantix.core.BlindSpot;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.BlackboardAttribute;
import org.sleuthkit.datamodel.DataArtifact;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/**
 * What Autopsy knows about the periods for which evidence was removed. Whoever clears a log forgets that the
 * browser, the registry and the file system kept their own records of the same time.
 */
public final class Activity {

    /** Results without a moment of their own, or far too many to say anything. */
    private static final Set<String> IGNORED = Set.of("TSK_WEB_COOKIE", "TSK_WEB_CACHE", "TSK_METADATA", "TSK_TL_EVENT", "TSK_OS_INFO",
            "TSK_WEB_FORM_AUTOFILL", "TSK_ASSOCIATED_OBJECT", "TSK_DATA_SOURCE_USAGE", "TSK_WEB_CATEGORIZATION");
    /** Periods looked at, newest first; a log cleared every day would otherwise fill the report. */
    private static final int MAX_PERIODS = 50;

    /** One Autopsy result inside the period. */
    public record Item(DataArtifact artifact, double time, String type, String text) {
    }

    public final BlindSpot spot;
    /** In order of time. */
    public final List<Item> items = new ArrayList<>();
    public long filesCreated;
    public long filesModified;

    private Activity(BlindSpot spot) {
        this.spot = spot;
    }

    /** Number of results per type, e.g. "Web History" -> 12. */
    public Map<String, Integer> counts() {
        Map<String, Integer> out = new LinkedHashMap<>();
        items.forEach(i -> out.merge(i.type, 1, Integer::sum));
        return out;
    }

    public static List<Activity> find(SleuthkitCase db, long source, List<BlindSpot> spots) throws TskCoreException {
        List<Activity> out = new ArrayList<>(spots.stream().distinct().sorted(Comparator.comparingDouble(BlindSpot::to).reversed())
                .limit(MAX_PERIODS).map(Activity::new).toList());
        if (out.isEmpty()) {
            return out;
        }
        for (BlackboardArtifact.Type type : db.getBlackboard().getArtifactTypesInUse(source)) {
            if (type.getCategory() != BlackboardArtifact.Category.DATA_ARTIFACT || IGNORED.contains(type.getTypeName())) {
                continue;
            }
            List<DataArtifact> all = db.getBlackboard().getDataArtifacts(type.getTypeID(), source);
            db.getBlackboard().loadBlackboardAttributes(all);
            for (DataArtifact a : all) {
                for (Activity activity : out) {
                    activity.add(a, type.getDisplayName());
                }
            }
        }
        for (Activity a : out) {
            a.items.sort(Comparator.comparingDouble(Item::time));
            String where = "data_source_obj_id = " + source + " AND meta_type = 1 AND " + Job.EXISTING + " AND %s BETWEEN " + (long) a.spot.from() + " AND "
                    + (long) a.spot.to();
            a.filesCreated = db.countFilesWhere(where.formatted("crtime"));
            a.filesModified = db.countFilesWhere(where.formatted("mtime"));
        }
        return out;
    }

    private void add(DataArtifact a, String type) throws TskCoreException {
        for (BlackboardAttribute v : a.getAttributes()) {
            if (v.getValueType() == BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DATETIME && spot.contains(v.getValueLong())) {
                items.add(new Item(a, v.getValueLong(), type, describe(a)));
                return;
            }
        }
    }

    private static final List<BlackboardAttribute.Type> TELLING = List.of(BlackboardAttribute.Type.TSK_PROG_NAME, BlackboardAttribute.Type.TSK_TEXT,
            BlackboardAttribute.Type.TSK_TITLE, BlackboardAttribute.Type.TSK_URL, BlackboardAttribute.Type.TSK_PATH, BlackboardAttribute.Type.TSK_DEVICE_MODEL,
            BlackboardAttribute.Type.TSK_NAME, BlackboardAttribute.Type.TSK_DOMAIN, BlackboardAttribute.Type.TSK_COMMENT);

    /** The one or two values that tell a person what this result is about. */
    static String describe(BlackboardArtifact a) throws TskCoreException {
        StringBuilder b = new StringBuilder();
        int used = 0;
        for (BlackboardAttribute.Type t : TELLING) {
            String s = TraceCheck.text(a, t);
            if (!s.isBlank() && used < 2) {
                b.append(used++ > 0 ? " | " : "").append(org.remnantix.core.Text.cut(s, 300));
            }
        }
        return b.length() > 0 ? b.toString() : a.getShortDescription();
    }
}
