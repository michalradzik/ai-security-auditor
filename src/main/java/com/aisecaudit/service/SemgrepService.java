package com.aisecaudit.service;

import com.aisecaudit.domain.Finding;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

@Service
public class SemgrepService {

    private static final Logger log = LoggerFactory.getLogger(SemgrepService.class);

    @Value("${app.semgrep.timeout-seconds:120}")
    private int timeoutSeconds;

    @Value("${app.semgrep.enabled:true}")
    private boolean semgrepEnabled;

    // "semgrep" from PATH, or a full path, e.g. C:\Python312\Scripts\semgrep.exe
    @Value("${app.semgrep.command:semgrep}")
    private String semgrepCommand;

    // "semgrep --version" starts Python, which on Windows can take several seconds
    @Value("${app.semgrep.version-check-timeout-seconds:30}")
    private int versionCheckTimeoutSeconds;

    private final List<String> rules = List.of(
            "p/java",
            "p/owasp-top-ten",
            "p/spring-security",
            "p/secrets"
    );

    private final SemgrepResultParser parser =
            new SemgrepResultParser(new ObjectMapper());

    /**
     * Analyzes the given files with Semgrep.
     * Returns an empty list when Semgrep is not
     * installed or disabled.
     */
    public List<Finding> analyze(
            Map<String, String> filesContent) {

        if (!semgrepEnabled) {
            log.info("Semgrep disabled " +
                    "(app.semgrep.enabled=false)");
            return Collections.emptyList();
        }

        if (filesContent.isEmpty()) {
            log.info("No files for Semgrep to analyze");
            return Collections.emptyList();
        }

        if (!isSemgrepAvailable()) {
            // isSemgrepAvailable() already logged the exact reason
            log.warn("Skipping static analysis");
            return Collections.emptyList();
        }

        Path tempDir = null;
        try {
            tempDir = Files.createTempDirectory(
                    "semgrep-audit-");
            Map<String, String> originalPaths =
                    writeFilesToTempDir(tempDir, filesContent);
            String jsonOutput = runSemgrep(tempDir);
            List<Finding> findings =
                    parser.parse(jsonOutput, originalPaths);

            log.info("Semgrep: {} potential issue(s) " +
                            "in {} file(s)",
                    findings.size(),
                    filesContent.size());
            return findings;

        } catch (Exception e) {
            log.error("Semgrep error: {}", e.getMessage());
            return Collections.emptyList();
        } finally {
            if (tempDir != null) {
                cleanupTempDir(tempDir);
            }
        }
    }

    private boolean isSemgrepAvailable() {
        Process process;
        try {
            process = semgrepProcess(List.of(semgrepCommand, "--version"))
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start();
        } catch (IOException e) {
            // the command could not be started at all: not installed or not on PATH
            log.warn("Semgrep not found ('{}'). Install it with: pip install semgrep, " +
                    "or set SEMGREP_COMMAND to the full path of semgrep.exe", semgrepCommand);
            return false;
        }
        try {
            boolean finished = process.waitFor(
                    versionCheckTimeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                log.warn("Semgrep is installed but did not answer --version within {}s",
                        versionCheckTimeoutSeconds);
                return false;
            }
            if (process.exitValue() != 0) {
                log.warn("'semgrep --version' failed with exit code {}",
                        process.exitValue());
                return false;
            }
            return true;
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** A ProcessBuilder with settings that make Semgrep start faster and work on Windows. */
    private ProcessBuilder semgrepProcess(List<String> command) {
        ProcessBuilder pb = new ProcessBuilder(command);
        // no network call to check for a newer Semgrep version on every run
        pb.environment().put("SEMGREP_ENABLE_VERSION_CHECK", "0");
        // UTF-8 everywhere, so Python on Windows does not fail on non-ASCII code
        pb.environment().put("PYTHONUTF8", "1");
        return pb;
    }

    /** Writes the files flat into the temp dir and returns temp file name -> original path. */
    private Map<String, String> writeFilesToTempDir(
            Path tempDir,
            Map<String, String> filesContent)
            throws IOException {

        Map<String, String> originalPaths = new HashMap<>();
        for (Map.Entry<String, String> entry :
                filesContent.entrySet()) {
            // Flatten the path (replace / with __)
            String safeFilename = entry.getKey()
                    .replace("/", "__")
                    .replace("\\", "__");

            Path filePath = tempDir.resolve(safeFilename);
            Files.writeString(filePath,
                    entry.getValue(),
                    StandardCharsets.UTF_8);
            originalPaths.put(safeFilename, entry.getKey());
        }
        return originalPaths;
    }

    private String runSemgrep(Path tempDir)
            throws Exception {

        List<String> command = new ArrayList<>();
        command.add(semgrepCommand);
        command.add("--json");
        command.add("--quiet");
        command.add("--no-git-ignore");

        for (String rule : rules) {
            command.add("--config");
            command.add(rule);
        }
        command.add(tempDir.toString());

        log.debug("Running Semgrep: {}",
                String.join(" ", command));

        // Output goes to files, not pipes: a full stderr buffer can no longer
        // block Semgrep, and waitFor() below really enforces the timeout
        // (reading a pipe to the end used to wait for the process first).
        Path stdoutFile = Files.createTempFile("semgrep-out-", ".json");
        Path stderrFile = Files.createTempFile("semgrep-err-", ".log");
        try {
            Process process = semgrepProcess(command)
                    .redirectOutput(stdoutFile.toFile())
                    .redirectError(stderrFile.toFile())
                    .start();

            boolean finished = process.waitFor(
                    timeoutSeconds, TimeUnit.SECONDS);

            if (!finished) {
                process.destroyForcibly();
                log.warn("Semgrep timed out after {}s",
                        timeoutSeconds);
                return "{\"results\": []}";
            }

            String stdout = Files.readString(
                    stdoutFile, StandardCharsets.UTF_8);
            String stderr = Files.readString(
                    stderrFile, StandardCharsets.UTF_8);

            int exitCode = process.exitValue();
            // exit code 0 or 1 = scan finished; 2+ = a real error
            if (exitCode > 1 && !stderr.isBlank()) {
                log.warn("Semgrep stderr: {}", stderr);
            }

            return stdout.isBlank()
                    ? "{\"results\": []}"
                    : stdout;
        } finally {
            Files.deleteIfExists(stdoutFile);
            Files.deleteIfExists(stderrFile);
        }
    }

    private void cleanupTempDir(Path tempDir) {
        // try-with-resources closes the directory handle (on Windows an open one blocks the delete)
        try (Stream<Path> paths = Files.walk(tempDir)) {
            paths.sorted(Comparator.reverseOrder())
                    .map(Path::toFile)
                    .forEach(File::delete);
        } catch (IOException e) {
            log.warn("Could not clean up the temp dir: {}",
                    e.getMessage());
        }
    }
}
