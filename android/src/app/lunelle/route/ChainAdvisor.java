package app.lunelle.route;

import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Pure-Java helpers behind the chain wizard: role hints for node names and validation of the
 * domains pasted into the multi-line custom domain box.
 *
 * <p>The scoring mirrors LunelleRoute-PC/src/core/aiPresets.js: strong line/landing features weigh
 * two, plain region names weigh one, so a mixed name such as 「香港家宽」 still lands on the more
 * specific exit role.
 */
final class ChainAdvisor {
  static final String ROLE_ENTRY = "entry";
  static final String ROLE_EXIT = "exit";
  static final String ROLE_NONE = "";

  private static final int STRONG = 2, WEAK = 1;
  private static final int MAX_HOST = 253, MAX_INPUT_CHARS = 4096, MAX_DOMAINS = 64;
  private static final Pattern SEPARATORS = Pattern.compile("[,\uFF0C;\uFF1B\\s]+");
  private static final Pattern CONTROL = Pattern.compile("[\u0000-\u001f\u007f]");
  private static final Pattern FORBIDDEN = Pattern.compile("[*\\[\\]@\\\\]");
  private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
  private static final Pattern NUMERIC = Pattern.compile("^\\d+$");
  private static final Pattern LABEL = Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");

  private static final List<Term> ENTRY_TERMS;
  private static final List<Term> EXIT_TERMS;

  static {
    List<Term> entry = new ArrayList<>();
    add(entry, STRONG, "iplc", "iepl", "cn2", "gia", "bgp", "relay", "transit",
        "专线", "中转", "前置", "低延迟");
    add(entry, WEAK, "香港", "hong kong", "hk", "日本", "japan", "jp", "东京", "大阪",
        "新加坡", "singapore", "sg", "台湾", "taiwan", "tw", "韩国", "korea", "kr", "优化");
    ENTRY_TERMS = Collections.unmodifiableList(entry);

    List<Term> exit = new ArrayList<>();
    add(exit, STRONG, "家宽", "住宅", "双isp", "isp", "原生", "native", "静态", "static",
        "纯净", "解锁", "落地", "exit", "landing", "ai", "gpt", "openai", "gemini", "claude");
    add(exit, WEAK, "美国", "united states", "usa", "us", "洛杉矶", "硅谷", "圣何塞",
        "美西", "美东", "英国", "uk", "德国", "de", "法国", "fr", "欧洲",
        "加拿大", "ca", "澳洲", "au");
    EXIT_TERMS = Collections.unmodifiableList(exit);
  }

  private ChainAdvisor() {}

  private static final class Term {
    private final String text;
    private final int weight;
    private final Pattern token;

    private Term(String text, int weight) {
      this.text = text;
      this.weight = weight;
      boolean ascii = true;
      for (int i = 0; i < text.length(); i++) {
        char c = text.charAt(i);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == ' ')) ascii = false;
      }
      // ASCII abbreviations (us/sg/ai…) must not match inside a word, so `network` stays clean
      // of `tw` and `plus` of `us`.
      String guard = "(?<![a-z0-9])" + Pattern.quote(text) + "(?![a-z0-9])";
      token = ascii ? Pattern.compile(guard) : null;
    }

    private boolean matches(String name) {
      return token == null ? name.contains(text) : token.matcher(name).find();
    }
  }

  private static void add(List<Term> terms, int weight, String... words) {
    for (String word : words) terms.add(new Term(word, weight));
  }

  private static final Pattern INFO = Pattern.compile(
      "剩余流量|流量剩余|套餐到期|到期时间|过期时间|过滤掉|重置|官网|网址|公告|traffic|expir(?:e|y|ation)|reset\\s*date",
      Pattern.CASE_INSENSITIVE);
  private static final Pattern HOME = Pattern.compile(
      "住宅|家宽|双线ISP|IPRoyal|residential|(?:^|[^a-z])ISP(?![a-z])", Pattern.CASE_INSENSITIVE);

  static boolean isInformation(String name) {
    return name != null && INFO.matcher(name).find();
  }

  static boolean isResidential(String name, String type) {
    return ResidentialProxy.PROTOCOLS.contains(type) || HOME.matcher(name).find();
  }

  static List<String> automaticEntries(Collection<String> local, Set<String> excluded) {
    List<String> candidates = new ArrayList<>();
    for (String name : local)
      if (name != null && !isInformation(name) && !excluded.contains(name)) candidates.add(name);
    return sortForEntry(candidates);
  }

  static String recommendRole(String nodeName) {
    if (nodeName == null || isInformation(nodeName)) return ROLE_NONE;
    String name = nodeName.toLowerCase(Locale.ROOT);
    if (name.trim().isEmpty()) return ROLE_NONE;
    int entry = score(name, ENTRY_TERMS), exit = score(name, EXIT_TERMS);
    if (entry == exit) return ROLE_NONE;
    return entry > exit ? ROLE_ENTRY : ROLE_EXIT;
  }

  private static int score(String name, List<Term> terms) {
    int total = 0;
    for (Term term : terms) if (term.matches(name)) total += term.weight;
    return total;
  }

  static List<String> sortForEntry(Collection<String> names) {
    return rank(names, ROLE_ENTRY);
  }

  static List<String> sortForExit(Collection<String> names) {
    return rank(names, ROLE_EXIT);
  }

  static List<String> sortForExit(Collection<String> names, Set<String> residentialNames) {
    if (names == null || residentialNames == null || residentialNames.isEmpty()) return sortForExit(names);
    List<String> residential = new ArrayList<>(), other = new ArrayList<>();
    for (String name : names) {
      if (name != null) (residentialNames.contains(name) ? residential : other).add(name);
    }
    residential.addAll(sortForExit(other));
    return Collections.unmodifiableList(residential);
  }

  private static List<String> rank(Collection<String> names, String role) {
    List<String> first = new ArrayList<>(), rest = new ArrayList<>(), info = new ArrayList<>();
    if (names != null)
      for (String name : names) {
        if (name == null) continue;
        (isInformation(name) ? info : role.equals(recommendRole(name)) ? first : rest).add(name);
      }
    first.addAll(rest);
    first.addAll(info);
    return Collections.unmodifiableList(first);
  }

  static final class DomainResult {
    final List<String> valid;
    final List<String> invalid;

    private DomainResult(List<String> valid, List<String> invalid) {
      this.valid = Collections.unmodifiableList(valid);
      this.invalid = Collections.unmodifiableList(invalid);
    }
  }

  /**
   * Splits the multi-line text box on commas, semicolons and whitespace, then keeps the host part
   * of every entry. Rejects IP literals, control characters, illegal labels and single-label
   * names; duplicates keep their first position.
   */
  static DomainResult normalizeCustomDomains(String input) {
    Set<String> valid = new LinkedHashSet<>();
    Set<String> invalid = new LinkedHashSet<>();
    if (input != null) {
      if (input.length() > MAX_INPUT_CHARS) {
        invalid.add("输入过长");
        return new DomainResult(new ArrayList<>(valid), new ArrayList<>(invalid));
      }
      for (String token : SEPARATORS.split(input)) {
        String text = token.trim();
        if (text.isEmpty()) continue;
        String host = toHostname(text);
        if (host == null) invalid.add(text);
        else if (valid.size() >= MAX_DOMAINS && !valid.contains(host)) invalid.add("域名数量超限");
        else valid.add(host);
      }
    }
    return new DomainResult(new ArrayList<>(valid), new ArrayList<>(invalid));
  }

  private static String toHostname(String token) {
    String text = token.trim();
    if (text.isEmpty() || CONTROL.matcher(text).find()) return null;

    if (text.contains("://")) {
      try {
        String host = new URI(text).getHost();
        if (host == null) return null;
        text = host;
      } catch (URISyntaxException invalid) {
        return null;
      }
    } else {
      if (text.startsWith("//")) text = text.substring(2);
      int cut = text.length();
      for (int i = 0; i < text.length(); i++) {
        char c = text.charAt(i);
        if (c == '/' || c == '?' || c == '#') {
          cut = i;
          break;
        }
      }
      text = text.substring(0, cut);
      int at = text.lastIndexOf('@');
      if (at >= 0) text = text.substring(at + 1);
      text = text.replaceFirst(":\\d{1,5}$", "");
    }

    if (text.startsWith("*.")) text = text.substring(2);
    int start = 0, end = text.length();
    while (start < end && text.charAt(start) == '.') start++;
    while (end > start && text.charAt(end - 1) == '.') end--;
    text = text.substring(start, end).toLowerCase(Locale.ROOT);
    if (text.isEmpty() || text.indexOf(':') >= 0 || FORBIDDEN.matcher(text).find()) return null;

    String ascii;
    try {
      ascii = IDN.toASCII(text);
    } catch (IllegalArgumentException invalid) {
      return null;
    }
    if (ascii.isEmpty() || ascii.length() > MAX_HOST) return null;
    if (!ascii.contains(".") || IPV4.matcher(ascii).matches()) return null;

    String[] labels = ascii.split("\\.", -1);
    for (String label : labels) if (!LABEL.matcher(label).matches()) return null;
    // An all-numeric TLD is not a domain; it would only sneak private addresses into rules.
    return NUMERIC.matcher(labels[labels.length - 1]).matches() ? null : ascii;
  }
}
