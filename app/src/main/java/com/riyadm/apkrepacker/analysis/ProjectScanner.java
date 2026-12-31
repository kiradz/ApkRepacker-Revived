package com.riyadm.apkrepacker.analysis;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/** Static checks over a decoded apktool project. Pure Java, so it can run outside Android. */
public final class ProjectScanner {

    public enum Kind { INFO, PERMISSION, EXPORTED, SECRET, URL }

    public static final class Finding {
        public final Kind kind;
        public final String title;
        public final File file;
        /** Character offset of the match inside {@link #file}. */
        public final int offset;

        Finding(Kind kind, String title, File file, int offset) {
            this.kind = kind;
            this.title = title;
            this.file = file;
            this.offset = offset;
        }
    }

    private static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";
    private static final int MAX_FILE_BYTES = 2 * 1024 * 1024;
    private static final int MAX_FINDINGS = 1000;

    private static final String[] NAMES = {
        "Google API key", "AWS access key", "Private key", "GitHub token", "Slack token", "Stripe live key"
    };
    private static final Pattern[] SECRETS = {
        Pattern.compile("AIza[0-9A-Za-z_\\-]{35}"),
        Pattern.compile("AKIA[0-9A-Z]{16}"),
        Pattern.compile("-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        Pattern.compile("gh[pousr]_[0-9A-Za-z]{36}"),
        Pattern.compile("xox[baprs]-[0-9A-Za-z\\-]{10,}"),
        Pattern.compile("sk_live_[0-9A-Za-z]{16,}")
    };
    private static final Pattern URL = Pattern.compile("https?://[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}[^\\s\"'<>\\\\]*");
    private static final Set<String> IGNORED_HOSTS = new HashSet<>(Arrays.asList(
            "schemas.android.com", "www.w3.org", "www.apache.org", "xmlpull.org", "ns.adobe.com"));
    private static final Set<String> SKIPPED_DIRS = new HashSet<>(Arrays.asList("build", "original", ".git"));

    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> seen = new HashSet<>();

    public static List<Finding> scan(File project) {
        ProjectScanner scanner = new ProjectScanner();
        scanner.manifest(new File(project, "AndroidManifest.xml"));
        scanner.walk(project, true);
        return scanner.findings;
    }

    private void add(Kind kind, String title, File file, int offset) {
        if (findings.size() < MAX_FINDINGS) findings.add(new Finding(kind, title, file, offset));
    }

    private void manifest(File file) {
        try {
            String text = read(file);
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setExpandEntityReferences(false);
            // The manifest comes from an untrusted APK: a real one never declares a DOCTYPE.
            if (text.contains("<!DOCTYPE")) throw new IOException("DOCTYPE in manifest");
            Element root;
            try (InputStream in = new FileInputStream(file)) {
                root = factory.newDocumentBuilder().parse(in).getDocumentElement();
            }
            add(Kind.INFO, "package: " + root.getAttribute("package"), file, 0);

            NodeList permissions = root.getElementsByTagName("uses-permission");
            for (int i = 0; i < permissions.getLength(); i++) {
                String name = attr((Element) permissions.item(i), "name");
                add(Kind.PERMISSION, name, file, Math.max(0, text.indexOf("\"" + name + "\"")));
            }

            NodeList apps = root.getElementsByTagName("application");
            for (int i = 0; i < apps.getLength(); i++) {
                for (String flag : new String[] {"debuggable", "allowBackup", "usesCleartextTraffic"}) {
                    if ("true".equals(attr((Element) apps.item(i), flag))) {
                        add(Kind.INFO, "android:" + flag + "=true", file, Math.max(0, text.indexOf("android:" + flag)));
                    }
                }
            }

            for (String tag : new String[] {"activity", "activity-alias", "service", "receiver", "provider"}) {
                NodeList nodes = root.getElementsByTagName(tag);
                for (int i = 0; i < nodes.getLength(); i++) {
                    Element element = (Element) nodes.item(i);
                    String exported = attr(element, "exported");
                    boolean implicit = exported.isEmpty() && !tag.equals("provider")
                            && element.getElementsByTagName("intent-filter").getLength() > 0;
                    if (!"true".equals(exported) && !implicit) continue;
                    String name = attr(element, "name");
                    String permission = attr(element, "permission");
                    String title = tag + ": " + name
                            + (permission.isEmpty() ? "" : "\npermission: " + permission);
                    add(Kind.EXPORTED, title, file, Math.max(0, text.indexOf("\"" + name + "\"")));
                }
            }
        } catch (Exception e) {
            add(Kind.INFO, "AndroidManifest.xml: " + e.getMessage(), file, 0);
        }
    }

    private static String attr(Element element, String name) {
        return element.getAttributeNS(ANDROID_NS, name);
    }

    private void walk(File dir, boolean top) {
        File[] children = dir.listFiles();
        if (children == null) return;
        Arrays.sort(children);
        for (File child : children) {
            if (Thread.currentThread().isInterrupted() || findings.size() >= MAX_FINDINGS) return;
            if (child.isDirectory()) {
                if (!(top && SKIPPED_DIRS.contains(child.getName())) && !isLink(child)) walk(child, false);
            } else if (child.getName().matches("(?i).+\\.(smali|xml|json|txt|properties|js|html)")
                    && child.length() <= MAX_FILE_BYTES && !isLink(child)) {
                content(child);
            }
        }
    }

    private static boolean isLink(File file) {
        try {
            File parent = file.getParentFile().getCanonicalFile();
            File here = new File(parent, file.getName());
            return !here.getCanonicalFile().equals(here);
        } catch (IOException e) {
            return true;
        }
    }

    private void content(File file) {
        String text;
        try {
            text = read(file);
        } catch (IOException e) {
            return;
        }
        for (int i = 0; i < SECRETS.length; i++) {
            Matcher m = SECRETS[i].matcher(text);
            while (m.find()) {
                if (seen.add(m.group() + file)) add(Kind.SECRET, NAMES[i] + "\n" + m.group(), file, m.start());
            }
        }
        Matcher m = URL.matcher(text);
        while (m.find()) {
            String url = m.group();
            String host = url.substring(url.indexOf("//") + 2).split("[/:?#]", 2)[0];
            if (!IGNORED_HOSTS.contains(host) && seen.add(url)) add(Kind.URL, url, file, m.start());
        }
    }

    private static String read(File file) throws IOException {
        byte[] data = new byte[(int) Math.min(file.length(), MAX_FILE_BYTES)];
        int total = 0;
        try (InputStream in = new FileInputStream(file)) {
            int count;
            while (total < data.length && (count = in.read(data, total, data.length - total)) > 0) total += count;
        }
        return new String(data, 0, total, StandardCharsets.UTF_8);
    }
}
