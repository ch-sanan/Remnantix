import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import javax.tools.ToolProvider;

/**
 * Builds and tests the extension with nothing but the Autopsy installation, which contains a complete JDK:
 *
 * <pre>
 *   "C:\Program Files\Autopsy-4.23.1\jre\bin\java.exe" Build.java          builds dist\remnantix-3.2.0.nbm
 *   "C:\Program Files\Autopsy-4.23.1\jre\bin\java.exe" Build.java test     builds it and runs the tests
 * </pre>
 *
 * The folder of Autopsy is found through the java.exe used; another one can be given with -Dautopsy=folder.
 */
public final class Build {

    private static final String VERSION = "3.2.0";
    private static final String ID = "org.remnantix.autopsy";
    private static final String FILE = "org-remnantix-autopsy";
    private static final Path ROOT = Path.of("").toAbsolutePath();
    private static final Path OUT = ROOT.resolve("build");

    private static final Map<String, String> SERVICES = Map.of(
            "org.sleuthkit.autopsy.ingest.IngestModuleFactory", "org.remnantix.autopsy.RemnantixModuleFactory",
            "org.sleuthkit.autopsy.report.GeneralReportModule", "org.remnantix.autopsy.TrustReport",
            "org.sleuthkit.autopsy.corecomponentinterfaces.DataContentViewer", "org.remnantix.autopsy.TrustTab");

    public static void main(String[] args) throws Exception {
        Path autopsy = Path.of(System.getProperty("autopsy", Path.of(System.getProperty("java.home")).getParent().toString()));
        Path modules = autopsy.resolve("autopsy/modules");
        Path core = modules.resolve("org-sleuthkit-autopsy-core.jar");
        if (!Files.isRegularFile(core)) {
            throw new IOException("No Autopsy found in " + autopsy + ". Use its own jre\\bin\\java.exe, or add -Dautopsy=folder.");
        }
        List<Path> path = new ArrayList<>(List.of(core));
        path.addAll(jars(modules.resolve("ext")));
        path.addAll(jars(autopsy.resolve("platform/lib")));
        path.addAll(jars(autopsy.resolve("platform/modules")).stream().filter(p -> p.getFileName().toString().startsWith("org-openide-")).toList());
        String classpath = String.join(File.pathSeparator, path.stream().map(Path::toString).toList());

        clean(OUT);
        compile(ROOT.resolve("src/main/java"), OUT.resolve("classes"), classpath);
        Path nbm = pack(OUT.resolve("classes"), ROOT.resolve("dist"));
        System.out.println("Built " + ROOT.relativize(nbm) + " (" + Files.size(nbm) + " bytes)");
        if (args.length > 0 && args[0].equals("test")) {
            String all = OUT.resolve("classes") + File.pathSeparator + classpath;
            compile(ROOT.resolve("src/test/java"), OUT.resolve("tests"), all);
            System.exit(test(autopsy, OUT.resolve("tests") + File.pathSeparator + ROOT.resolve("src/test/resources") + File.pathSeparator + all));
        }
    }

    private static List<Path> jars(Path folder) throws IOException {
        try (Stream<Path> s = Files.list(folder)) {
            return s.filter(p -> p.toString().endsWith(".jar") && !p.toString().endsWith("-sources.jar")).sorted().toList();
        }
    }

    /** Empties the build folder, which holds only what this program made. */
    private static void clean(Path folder) throws IOException {
        if (Files.isDirectory(folder)) {
            try (Stream<Path> s = Files.walk(folder)) {
                for (Path p : s.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(p);
                }
            }
        }
    }

    private static void compile(Path source, Path target, String classpath) throws IOException {
        Files.createDirectories(target);
        List<String> args = new ArrayList<>(List.of("--release", "17", "-encoding", "UTF-8", "-Xlint:all,-classfile,-path,-processing", "-Werror", "-proc:none",
                "-d", target.toString(), "-cp", classpath));
        try (Stream<Path> s = Files.walk(source)) {
            s.filter(p -> p.toString().endsWith(".java")).sorted().map(Path::toString).forEach(args::add);
        }
        if (ToolProvider.getSystemJavaCompiler().run(null, null, null, args.toArray(String[]::new)) != 0) {
            throw new IOException("The source could not be compiled.");
        }
    }

    // ---------------------------------------------------------------- packing

    private static Path pack(Path classes, Path dist) throws IOException {
        Map<String, byte[]> jar = new TreeMap<>();
        try (Stream<Path> s = Files.walk(classes)) {
            for (Path p : s.filter(Files::isRegularFile).toList()) {
                jar.put(classes.relativize(p).toString().replace('\\', '/'), Files.readAllBytes(p));
            }
        }
        SERVICES.forEach((service, type) -> jar.put("META-INF/services/" + service, utf8(type + "\n")));
        jar.put("org/remnantix/autopsy/Bundle.properties", utf8("OpenIDE-Module-Name=Remnantix\nOpenIDE-Module-Display-Category=Ingest Module\n"
                + "OpenIDE-Module-Short-Description=Finds tampered evidence\nOpenIDE-Module-Long-Description=" + ABOUT + "\n"));
        Manifest m = new Manifest();
        Attributes a = m.getMainAttributes();
        a.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        a.putValue("OpenIDE-Module", ID);
        a.putValue("OpenIDE-Module-Specification-Version", VERSION);
        a.putValue("OpenIDE-Module-Implementation-Version", VERSION);
        a.putValue("OpenIDE-Module-Localizing-Bundle", "org/remnantix/autopsy/Bundle.properties");
        a.putValue("OpenIDE-Module-Public-Packages", "-");
        a.putValue("OpenIDE-Module-Java-Dependencies", "Java > 17");
        a.putValue("OpenIDE-Module-Module-Dependencies", DEPENDENCIES);
        a.putValue("OpenIDE-Module-Requires", "org.openide.modules.ModuleFormat1");
        a.putValue("AutoUpdate-Show-In-Client", "true");
        ByteArrayOutputStream manifest = new ByteArrayOutputStream();
        m.write(manifest);

        Map<String, byte[]> nbm = new TreeMap<>();
        nbm.put("Info/info.xml", utf8(INFO));
        nbm.put("netbeans/modules/" + FILE + ".jar", zip(manifest.toByteArray(), jar));
        nbm.put("netbeans/config/Modules/" + FILE + ".xml", utf8(CONFIG));
        Files.createDirectories(dist);
        return Files.write(dist.resolve("remnantix-" + VERSION + ".nbm"), zip(utf8("Manifest-Version: 1.0\r\n\r\n"), nbm));
    }

    /** The same input always gives the same file. */
    private static byte[] zip(byte[] manifest, Map<String, byte[]> files) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(out)) {
            entry(z, JarFile.MANIFEST_NAME, manifest);
            for (Map.Entry<String, byte[]> f : files.entrySet()) {
                entry(z, f.getKey(), f.getValue());
            }
        }
        return out.toByteArray();
    }

    private static void entry(ZipOutputStream z, String name, byte[] data) throws IOException {
        ZipEntry e = new ZipEntry(name);
        e.setTimeLocal(java.time.LocalDateTime.of(2026, 1, 1, 0, 0));
        z.putNextEntry(e);
        z.write(data);
        z.closeEntry();
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    // ---------------------------------------------------------------- testing

    private static int test(Path autopsy, String classpath) throws IOException, InterruptedException {
        List<String> classes;
        try (Stream<Path> s = Files.walk(ROOT.resolve("src/test/java"))) {
            classes = s.map(p -> ROOT.resolve("src/test/java").relativize(p).toString()).filter(p -> p.endsWith("Test.java"))
                    .map(p -> p.substring(0, p.length() - 5).replace(File.separatorChar, '.')).sorted().toList();
        }
        Path arguments = Files.writeString(OUT.resolve("test.args"), "-cp \"" + classpath.replace("\\", "\\\\") + "\"");
        Path quiet = Files.writeString(OUT.resolve("logging.properties"), "handlers=java.util.logging.ConsoleHandler\n.level=SEVERE\n");
        // The classes do not depend on each other, so some of them run at the same time.
        Queue<String> waiting = new ConcurrentLinkedQueue<>(classes);
        AtomicInteger failed = new AtomicInteger();
        List<Thread> workers = new ArrayList<>();
        for (int i = 0; i < Integer.getInteger("parallel", 3); i++) {
            Thread t = new Thread(() -> {
                for (String c = waiting.poll(); c != null; c = waiting.poll()) {
                    try {
                        failed.addAndGet(test(autopsy, arguments, quiet, c) == 0 ? 0 : 1);
                    } catch (IOException | InterruptedException e) {
                        System.out.println(c + " could not run: " + e);
                        failed.incrementAndGet();
                    }
                }
            });
            workers.add(t);
            t.start();
        }
        for (Thread t : workers) {
            t.join();
        }
        System.out.println(failed.get() == 0 ? "ALL UNIT TESTS PASSED" : "UNIT TESTS FAILED in " + failed + " classes");
        return failed.get() == 0 ? 0 : 1;
    }

    private static int test(Path autopsy, Path arguments, Path quiet, String name) throws IOException, InterruptedException {
        // A folder of its own for each run, because Autopsy's engine unpacks its library there.
        Path temporary = Files.createDirectories(OUT.resolve("tmp").resolve(name));
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-Xmx512m", "-Djava.awt.headless=true",
                "-Djava.io.tmpdir=" + temporary, "-Djava.util.logging.config.file=" + quiet, "@" + arguments, "org.junit.runner.JUnitCore", name));
        System.getProperties().stringPropertyNames().stream().filter(n -> n.equals("first") || n.equals("disks")).forEach(n -> command.add(1, "-D" + n + "=" + System.getProperty(n)));
        ProcessBuilder b = new ProcessBuilder(command).redirectErrorStream(true);
        // Autopsy's engine needs its own libraries, before any others with the same names.
        b.environment().merge("PATH", autopsy.resolve("autopsy/modules/lib") + File.pathSeparator + autopsy.resolve("jre/bin"),
                (old, own) -> own + File.pathSeparator + old);
        Process p = b.start();
        try (InputStream in = p.getInputStream()) {
            String text = String.join("\n", new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().filter(l -> !l.startsWith("SLF4J") && !l.isBlank()).toList());
            synchronized (Build.class) {
                System.out.println("== " + name + "\n" + text);
            }
        }
        return p.waitFor();
    }

    // ---------------------------------------------------------------- texts

    private static final String ABOUT = "Checks whether the evidence in an Autopsy case was tampered with: falsified file dates, cleared, edited or missing logs, "
            + "wiped files and evidence-destroying commands. Shows what happened while evidence was missing.";
    private static final String DEPENDENCIES = "org.openide.nodes > 7.62, org.openide.util > 9.25, org.openide.util.lookup > 8.51, org.openide.util.ui > 9.25, "
            + "org.sleuthkit.autopsy.core/10 > 10.26";
    private static final String INFO = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE module PUBLIC "-//NetBeans//DTD Autoupdate Module Info 2.5//EN" "http://www.netbeans.org/dtds/autoupdate-info-2_5.dtd">
            <module codenamebase="%1$s" distribution="" downloadsize="0" homepage="" license="1" moduleauthor="Remnantix" needsrestart="true" releasedate="2026/12/31">
              <manifest AutoUpdate-Show-In-Client="true" OpenIDE-Module="%1$s" OpenIDE-Module-Display-Category="Ingest Module" OpenIDE-Module-Implementation-Version="%2$s" \
            OpenIDE-Module-Java-Dependencies="Java &gt; 17" OpenIDE-Module-Long-Description="%3$s" OpenIDE-Module-Module-Dependencies="%4$s" \
            OpenIDE-Module-Name="Remnantix" OpenIDE-Module-Requires="org.openide.modules.ModuleFormat1" OpenIDE-Module-Short-Description="Finds tampered evidence" \
            OpenIDE-Module-Specification-Version="%2$s"/>
              <license name="1">Provided as is, without warranty. Confirm every finding by hand before using it as evidence.</license>
            </module>
            """.formatted(ID, VERSION, ABOUT, DEPENDENCIES.replace(">", "&gt;"));
    private static final String CONFIG = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE module PUBLIC "-//NetBeans//DTD Module Status 1.0//EN"
                                    "http://www.netbeans.org/dtds/module-status-1_0.dtd">
            <module name="%s">
                <param name="autoload">false</param>
                <param name="eager">false</param>
                <param name="enabled">true</param>
                <param name="jar">modules/%s.jar</param>
                <param name="reloadable">false</param>
            </module>
            """.formatted(ID, FILE);
}
