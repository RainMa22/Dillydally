package me.rainma22.dillydally.handler;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

/**
 * Serves a single HTML file for all matching routes, delegating routing and
 * rendering to client-side code (e.g., SPAs).
 *
 * <p>
 * Note for configurators: you will likely still need a {@link FileHandler}
 * mounted on a separate path for serving static assets.
 */
public class ClientSideHandler implements HttpHandler {
    private static final Logger logger = LogManager.getLogger();
    // Maximum file size (64 KiB) eligible for in-memory caching.
    private static final long MAX_CACHE_SIZE_BYTES = 64 * 1024L;
    private static final byte[] NOT_FOUND_BODY = "<h1>Not Found</h1>".getBytes(StandardCharsets.UTF_8);

    private record CachedFile(byte[] content, Instant lastModified) {
    }

    private final Path servingFile;
    private AtomicReference<CachedFile> cache = new AtomicReference<>();

    public ClientSideHandler(Path servingFile) {
        this.servingFile = servingFile.toAbsolutePath().normalize();
    }

    @Override
    public void handle(HttpExchange exch) throws IOException {
        try {
            if (!Files.exists(servingFile) || !Files.isRegularFile(servingFile)) {
                // Do not call toRealPath() here because the file may not exist.
                logger.warn("The file required \"{}\" does not exist or is a directory!", servingFile);
                exch.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
                exch.sendResponseHeaders(404, NOT_FOUND_BODY.length);
                exch.getResponseBody().write(NOT_FOUND_BODY);
                return;
            }

            String contentType = Files.probeContentType(servingFile);
            if (contentType != null) {
                exch.getResponseHeaders().set("Content-Type", contentType);
            }

            // Cache small files in memory and refresh only when the file's mtime advances.
            if (Files.size(servingFile) <= MAX_CACHE_SIZE_BYTES) {
                Instant fileLastModified = Files.getLastModifiedTime(servingFile).toInstant();
                CachedFile snapshot = cache.get();
                if (snapshot == null || snapshot.lastModified().isBefore(fileLastModified)) {
                    byte[] content = Files.readAllBytes(servingFile);
                    snapshot = new CachedFile(content, fileLastModified);
                    cache.set(snapshot);
                }
                exch.sendResponseHeaders(200, snapshot.content().length);
                exch.getResponseBody().write(snapshot.content());
                return;
            }

            // Stream files larger than MAX_CACHE_SIZE_BYTES directly from disk and drop any
            // stale cache.
            cache.set(null);
            try (InputStream in = Files.newInputStream(servingFile)) {
                exch.sendResponseHeaders(200, 0);
                in.transferTo(exch.getResponseBody());
            }
        } finally {
            exch.close();
        }
    }

}
