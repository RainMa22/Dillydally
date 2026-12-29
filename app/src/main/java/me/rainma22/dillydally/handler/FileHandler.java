package me.rainma22.dillydally.handler;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.ArrayList;
import java.util.Formatter;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

import org.apache.commons.lang3.tuple.Pair;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import me.rainma22.dillydally.exceptions.DillyDallyRuntimeException;

public class FileHandler implements HttpHandler {
    private final Path fileDir;
    private static final Logger LOGGER = LogManager.getLogger();
    private final List<PathMatcher> excludes = new ArrayList<>();

    public FileHandler(Path fileDir) {
        this(fileDir, List.of());
    }

    public FileHandler(Path fileDir, List<String> excludeGlobs) {
        this.fileDir = fileDir.toAbsolutePath().normalize();
        FileSystem fs = FileSystems.getDefault();
        for (String rawPattern : excludeGlobs) {
            if (rawPattern == null || rawPattern.isBlank()) {
                continue;
            }
            String pattern = rawPattern.startsWith("/") ? rawPattern.substring(1) : rawPattern;
            excludes.add(fs.getPathMatcher("glob:" + pattern));
            // Java's glob "**/" does not match root-level entries, so register the root
            // form too.
            if (pattern.startsWith("**/")) {
                excludes.add(fs.getPathMatcher("glob:" + pattern.substring(3)));
            }
        }
    }

    private boolean isExcluded(Path realRoot, Path candidate) {
        if (excludes.isEmpty()) {
            return false;
        }
        Path realCandidate;
        try {
            realCandidate = candidate.toRealPath();
        } catch (IOException e) {
            return true;
        }
        if (!realCandidate.startsWith(realRoot)) {
            return true;
        }
        Path relative = realRoot.relativize(realCandidate);
        if (relative.toString().isEmpty()) {
            return false;
        }
        for (Path current = relative; current != null; current = current.getParent()) {
            final Path pathToCheck = current;
            if (excludes.stream().anyMatch(matcher -> matcher.matches(pathToCheck))) {
                return true;
            }
        }
        return false;
    }

    private Supplier<Optional<InputStream>> getStreamIfExists(Path path) {
        return () -> {
            try {
                return Optional.of(Files.newInputStream(path));
            } catch (Exception e) {
                return Optional.empty();
            }
        };
    }

    private ByteArrayInputStream listFilesAsHtml(Path path, Path realRoot) throws IOException {
        StringBuilder doc = new StringBuilder("<!DOCTYPE HTML>\n<html><body><ul>");
        Formatter entryFormatter = new Formatter(doc);
        try (var subFiles = Files.list(path)) {
            subFiles
                    .filter(subfile -> !isExcluded(realRoot, subfile))
                    .sorted((p1, p2) -> {
                        if (Files.isDirectory(p1) && !Files.isDirectory(p2)) {
                            return -1;
                        } else if (!Files.isDirectory(p1) && Files.isDirectory(p2)) {
                            return 1;
                        } else {
                            return p1.compareTo(p2);
                        }
                    })
                    .map(p -> {
                        String pathString = path.toAbsolutePath().relativize(p.toAbsolutePath())
                                .toString();
                        boolean isFolder = Files.isDirectory(p);
                        return (Pair<String, String>) Pair.of(pathString, pathString.concat(isFolder ? "/" : ""));
                    })
                    .forEach(pair -> entryFormatter.format("<li><a href=%s>%s</a></li>",
                            URLEncoder.encode(pair.getLeft(), StandardCharsets.UTF_8),
                            pair.getRight()));
            
            doc.append("</ul></body></html>");
            byte[] res = doc.toString()
                    .getBytes(StandardCharsets.UTF_8);
            return new ByteArrayInputStream(res);
        }
    }

    @Override
    public void handle(HttpExchange exch) throws IOException {
        String contextPath = exch.getHttpContext().getPath();
        String requestPath = URLDecoder.decode(exch.getRequestURI().getPath(), StandardCharsets.UTF_8);
        String relativePath = requestPath.startsWith(contextPath)
                ? requestPath.substring(contextPath.length())
                : requestPath;
        while (relativePath.startsWith("/")) {
            relativePath = relativePath.substring(1);
        }
        Path path = fileDir.resolve(relativePath).normalize();
        String fileName = "%s %s".formatted(path, fileDir);
        try {
            Path realRoot = fileDir.toRealPath();
            if (Files.notExists(path) || !path.toRealPath().startsWith(realRoot)
                    || isExcluded(realRoot, path)) {
                exch.getResponseHeaders().set("Content-Type", "text/html");
                byte[] res = "<h1>Not Found</h1>".getBytes();

                exch.sendResponseHeaders(404, res.length);
                LOGGER.info("%s %d".formatted(fileName, 404));
                exch.getResponseBody().write(res);
                return;
            }
            Path realPath = path.toRealPath();
            if (Files.isDirectory(realPath)) {
                if (!exch.getRequestURI().getPath().endsWith("/")) {
                    exch.getResponseHeaders().add("Location", exch.getRequestURI().getPath() + "/");
                    exch.sendResponseHeaders(307, -1);
                    exch.close();
                    return;
                }
                exch.getResponseHeaders().set("Content-Type", "text/html");
                InputStream res = getStreamIfExists(realPath.resolve("index.html")).get()
                        .or(getStreamIfExists(realPath.resolve("index.htm")))
                        .orElseGet(() -> {
                            try {
                                return listFilesAsHtml(realPath, realRoot);
                            } catch (IOException e) {
                                String errMsg = "Unexpected Exception when listing directory %s as HTML";
                                throw new DillyDallyRuntimeException(errMsg.formatted(realPath), e);
                            }
                        });

                exch.sendResponseHeaders(200, 0);
                LOGGER.info("%s %d".formatted(fileName, 200));
                res.transferTo(exch.getResponseBody());
                return;
            } else {
                String contentType = Files.probeContentType(realPath);
                if (contentType != null) {
                    exch.getResponseHeaders().set("Content-Type", contentType);
                }
                try (var in = realPath.toUri().toURL().openStream()) {
                    exch.sendResponseHeaders(200, 0);
                    LOGGER.info("%s %d".formatted(fileName, 200));
                    in.transferTo(exch.getResponseBody());
                }
                return;
            }

        } catch (Exception e) {
            e.printStackTrace();
            exch.sendResponseHeaders(500, 0);
            LOGGER.info("%s %d".formatted(fileName, 500));
        } finally {
            exch.close();
        }
    }
}
