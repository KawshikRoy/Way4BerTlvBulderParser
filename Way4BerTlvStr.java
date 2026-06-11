package com.itcbd.core.bertlv;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class Way4BerTlvStr {

    // ======================================================== public API

    /** Insert or replace a tag value. Returns the new TLV string. */
    public static String SET_OW_TAG_VALUE(String tlv, String tagPath,
                                          String value, char type) {
        String buf = (tlv == null) ? "" : tlv;
        List<String> path = splitTags(tagPath.toUpperCase());
        return setAtLevel(buf, path, 0, value, Character.toUpperCase(type));
    }

    /** Read a tag value (type character stripped). Returns null if absent. */
    public static String GET_OW_TAG_VALUE(String tlv, String tagPath, char type) {
        String buf = (tlv == null) ? "" : tlv;
        List<String> path = splitTags(tagPath.toUpperCase());
        return getAtLevel(buf, path, 0, Character.toUpperCase(type));
    }

    // ======================================================== TLV entry

    private static final class Entry {
        String tag;     // hex characters
        String value;   // value characters (type char + data, or nested TLVs)
        Entry(String t, String v) { tag = t; value = v; }

        String encode() { return tag + encodeLength(value.length()) + value; }
    }

    // ======================================================== SET (recursive)

    private static String setAtLevel(String level, List<String> path,
                                     int idx, String value, char type) {
        List<Entry> entries = parseLevel(level);
        String tag = path.get(idx);
        boolean last = (idx == path.size() - 1);

        Entry found = null;
        for (Entry e : entries) if (e.tag.equals(tag)) { found = e; break; }

        if (last) {
            String newValue = type + value;            // type char + literal data
            if (found != null) found.value = newValue;
            else entries.add(new Entry(tag, newValue));
        } else {
            String inner = (found != null) ? found.value : "";
            String newInner = setAtLevel(inner, path, idx + 1, value, type);
            if (found != null) found.value = newInner;
            else entries.add(new Entry(tag, newInner));
        }

        StringBuilder sb = new StringBuilder();
        for (Entry e : entries) sb.append(e.encode());
        return sb.toString();
    }

    // ======================================================== GET (recursive)

    private static String getAtLevel(String level, List<String> path,
                                     int idx, char type) {
        for (Entry e : parseLevel(level)) {
            if (!e.tag.equals(path.get(idx))) continue;
            if (idx == path.size() - 1) {
                if (e.value.isEmpty()) return "";
                return e.value.substring(1);           // strip the type char
            }
            return getAtLevel(e.value, path, idx + 1, type);
        }
        return null;                                   // tag not found
    }

    // ======================================================== parsing

    /** Parse one nesting level into entries. Lengths count CHARACTERS. */
    private static List<Entry> parseLevel(String s) {
        List<Entry> out = new ArrayList<>();
        int p = 0, n = s.length();
        while (p + 4 <= n) {
            // ---- tag: 2 hex chars per byte; BER multi-byte rule
            int tagStart = p;
            int first = Integer.parseInt(s.substring(p, p + 2), 16);
            p += 2;
            if ((first & 0x1F) == 0x1F) {
                int b;
                do { b = Integer.parseInt(s.substring(p, p + 2), 16); p += 2; }
                while ((b & 0x80) != 0);
            }
            String tag = s.substring(tagStart, p);

            // ---- length: 2 hex chars (0x81/0x82 extended)
            int len = Integer.parseInt(s.substring(p, p + 2), 16);
            p += 2;
            if (len == 0x81) {
                len = Integer.parseInt(s.substring(p, p + 2), 16); p += 2;
            } else if (len == 0x82) {
                len = Integer.parseInt(s.substring(p, p + 4), 16); p += 4;
            } else if (len > 0x7F) {
                throw new IllegalArgumentException("Bad length byte at pos " + p);
            }

            // ---- value: 'len' literal characters
            String value = s.substring(p, p + len);
            p += len;
            out.add(new Entry(tag, value));
        }
        return out;
    }

    /** Split a tag path like "F0E0C0" or "FF01C1" into individual tags. */
    private static List<String> splitTags(String pathHex) {
        List<String> tags = new ArrayList<>();
        int p = 0;
        while (p < pathHex.length()) {
            int start = p;
            int first = Integer.parseInt(pathHex.substring(p, p + 2), 16);
            p += 2;
            if ((first & 0x1F) == 0x1F) {
                int b;
                do { b = Integer.parseInt(pathHex.substring(p, p + 2), 16); p += 2; }
                while ((b & 0x80) != 0);
            }
            tags.add(pathHex.substring(start, p));
        }
        return tags;
    }
    /** Pretty-printed tree of the whole TLV string. */
    public static String DUMP_OW_TAGS(String tlv) {
        StringBuilder sb = new StringBuilder();
        dump((tlv == null) ? "" : tlv, "", 0, sb);
        return sb.toString();
    }

    private static void dump(String level, String path, int indent, StringBuilder sb) {
        for (Entry e : parseLevel(level)) {
            String full = path + e.tag;
            String pad = "  ".repeat(indent);
            if (isConstructed(e)) {
                sb.append(String.format("%s%s  len=%02X (%d)  [constructed]%n",
                        pad, e.tag, e.value.length(), e.value.length()));
                dump(e.value, full, indent + 1, sb);
            } else {
                char t = e.value.isEmpty() ? '?' : e.value.charAt(0);
                sb.append(String.format("%s%s  len=%02X (%d)  type=%c  value='%s'  path=%s%n",
                        pad, e.tag, e.value.length(), e.value.length(),
                        t, e.value.isEmpty() ? "" : e.value.substring(1), full));
            }
        }
    }
    /** Constructed = bit 0x20 set in first tag byte AND value parses as nested TLV. */
    private static boolean isConstructed(Entry e) {
        int first = Integer.parseInt(e.tag.substring(0, 2), 16);
        if ((first & 0x20) == 0) return false;
        return parsesAsTlv(e.value);
    }

    private static boolean parsesAsTlv(String s) {
        try {
            int p = 0, n = s.length();
            while (p + 4 <= n) {
                int first = Integer.parseInt(s.substring(p, p + 2), 16);
                p += 2;
                if ((first & 0x1F) == 0x1F) {
                    int b;
                    do { b = Integer.parseInt(s.substring(p, p + 2), 16); p += 2; }
                    while ((b & 0x80) != 0);
                }
                int len = Integer.parseInt(s.substring(p, p + 2), 16);
                p += 2;
                if (len == 0x81)      { len = Integer.parseInt(s.substring(p, p + 2), 16); p += 2; }
                else if (len == 0x82) { len = Integer.parseInt(s.substring(p, p + 4), 16); p += 4; }
                else if (len > 0x7F)  return false;
                p += len;
                if (p > n) return false;
            }
            return p == n && n > 0;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /**
     * Extract every primitive tag as a flat map: full tag path -> value.
     * Example key/value: "F0E0C2" -> "4791610700042246"
     */
    public static java.util.LinkedHashMap<String, String> GET_ALL_TAGS(String tlv) {
        java.util.LinkedHashMap<String, String> out = new java.util.LinkedHashMap<>();
        collect((tlv == null) ? "" : tlv, "", out);
        return out;
    }
    private static void collect(String level, String path,
                                java.util.LinkedHashMap<String, String> out) {
        for (Entry e : parseLevel(level)) {
            String full = path + e.tag;
            if (isConstructed(e)) collect(e.value, full, out);
            else out.put(full, e.value.isEmpty() ? "" : e.value.substring(1));
        }
    }

    /** Length in hex characters; counts value CHARACTERS. */
    private static String encodeLength(int len) {
        if (len < 0x80)    return String.format("%02X", len);
        if (len <= 0xFF)   return String.format("81%02X", len);
        if (len <= 0xFFFF) return String.format("82%04X", len);
        throw new IllegalArgumentException("Length too large: " + len);
    }

    public static String BUILD_OW_TLV_TYPED(java.util.Map<String, String> tagValues) {
        String buf = "";
        for (var e : tagValues.entrySet()) {
            String v = e.getValue();
            char type = 'T';
            if (v != null && v.length() >= 2 && v.charAt(1) == ':'
                    && "T8DFB".indexOf(v.charAt(0)) >= 0) {
                type = v.charAt(0);
                v = v.substring(2);
            }
            buf = SET_OW_TAG_VALUE(buf, e.getKey(), v, type);
        }
        return buf;
    }

    private static Map<String, String> getStringStringMap() {
        Map<String, String> dataMap = new HashMap<>();

        dataMap.put("F0E4C3", "10");
        dataMap.put("F0D0", "TRXN_TYPE");
        dataMap.put("F0D1", "ATM_FT_CREDIT");
        dataMap.put("F0E0C2", "4791610700042246");
        dataMap.put("F0E0C1", "0011-1010001559");
        dataMap.put("F0E0C3", "ITCL");
        dataMap.put("F0E0C4", "MDBL");
        dataMap.put("F0E2C1", "241320");
        dataMap.put("EBE1F1C1", "88029830310");
        dataMap.put("EBE1F1C5", "info@itcbd.com");
        dataMap.put("E8CF", "itcbd.com");
        return dataMap;
    }

    public static void main(String[] args) {
        Map<String, String> dataMap = getStringStringMap();
        System.out.println("**********Generated BERTLV DATA************\n"+ BUILD_OW_TLV_TYPED(dataMap));
        /*System.out.println("**********Preparing BERTLV DATA************\n");
        String berTlvIn = null;
        String F0D0 = "TRXN_TYPE";
        String F0D1 = "POS_BI";
        String F0E0C0 = "POS Balance Inquiry from APPS";
        berTlvIn = SET_OW_TAG_VALUE(berTlvIn, "F0D0", F0D0, 'T');
        berTlvIn = SET_OW_TAG_VALUE(berTlvIn, "F0D1", F0D1, 'T');
        berTlvIn = SET_OW_TAG_VALUE(berTlvIn, "F0E0C0", F0E0C0, 'T');
        System.out.println("F0D0  ==> " + F0D0);
        System.out.println("F0D1  ==> " + F0D1);
        System.out.println("F0E0C0  ==> " + F0E0C0);
        System.out.println("**********Generated BERTLV DATA**********\n"+berTlvIn);
        berTlvIn = "F079E03BC405TMDBLC305TITCLC211T4791610700042246C110T0011-1010001559E20BC107T241320D00ATTRXN_TYPED10ETATM_FT_CREDITE407C303T10E80ECF0ATitcbd.comEB2BE127F123C50FTinfo@itcbd.comC10CT88029830310";
        System.out.println("**********BERTLV DATA Parsing************\n"+berTlvIn);
        System.out.println("**********BERTLV DATA Tree************\n" + DUMP_OW_TAGS(berTlvIn));
        for (var e : GET_ALL_TAGS(berTlvIn).entrySet())
            System.out.println(e.getKey() + " = " + e.getValue());
        System.out.println("F0D0  ==> " + GET_OW_TAG_VALUE(berTlvIn, "F0D0", 'T'));
        System.out.println("F0D1  ==> " + GET_OW_TAG_VALUE(berTlvIn, "F0D1", 'T'));
        System.out.println("F0E2C1  ==> " + GET_OW_TAG_VALUE(berTlvIn, "F0E2C1", 'T'));
        System.out.println("EBE1F1C5  ==> " + GET_OW_TAG_VALUE(berTlvIn, "EBE1F1C5", 'T'));*/
    }


}


