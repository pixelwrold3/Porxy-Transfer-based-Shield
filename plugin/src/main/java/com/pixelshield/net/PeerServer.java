package com.pixelshield.net;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.pixelshield.config.ConfigManager;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.Executors;
import java.util.function.Function;

/**
 * Lightweight plugin-to-plugin HTTP server running on the allocated plugin-port.
 * Authenticated via the shared groupSecret issued by the Web Panel.
 */
public class PeerServer {
    private final ConfigManager config;
    private final PanelClient panelClient;
    private final Gson gson = new Gson();
    private HttpServer server;

    public interface PeerHandler {
        JsonObject onAllow(JsonObject body);
        JsonObject onRelease(JsonObject body);
        boolean hasPlayer(String uuid);
        default boolean isPlayerOnline(String uuid, String username) {
            return hasPlayer(uuid);
        }
    }

    public PeerServer(ConfigManager config, PanelClient panelClient) {
        this.config = config;
        this.panelClient = panelClient;
    }

    public void start(PeerHandler handler) throws IOException {
        InetSocketAddress addr = new InetSocketAddress(config.pluginBindHost, config.pluginPort);
        server = HttpServer.create(addr, 0);
        server.setExecutor(Executors.newCachedThreadPool());

        server.createContext("/peer/ping", ex -> {
            if (!checkAuth(ex)) return;
            JsonObject out = new JsonObject();
            out.addProperty("ok", true);
            out.addProperty("type", config.proxyType);
            sendJson(ex, 200, out);
        });

        server.createContext("/peer/allow", ex -> {
            if (!checkAuth(ex)) return;
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, err("Method not allowed"));
                return;
            }
            JsonObject body = readJson(ex);
            JsonObject res = handler.onAllow(body);
            sendJson(ex, 200, res != null ? res : ok());
        });

        server.createContext("/peer/release", ex -> {
            if (!checkAuth(ex)) return;
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, err("Method not allowed"));
                return;
            }
            JsonObject body = readJson(ex);
            JsonObject res = handler.onRelease(body);
            sendJson(ex, 200, res != null ? res : ok());
        });

        server.createContext("/peer/has-player", ex -> {
            if (!checkAuth(ex)) return;
            String query = ex.getRequestURI().getQuery();
            String uuid = queryParam(query, "uuid");
            String username = queryParam(query, "username");
            boolean strict = "true".equalsIgnoreCase(queryParam(query, "strict"));
            boolean present;
            if (strict) {
                present = handler.isPlayerOnline(
                        uuid != null ? uuid.toLowerCase() : "",
                        username != null ? username : ""
                );
            } else {
                present = uuid != null && handler.hasPlayer(uuid.toLowerCase());
            }
            JsonObject out = new JsonObject();
            out.addProperty("ok", true);
            out.addProperty("present", present);
            sendJson(ex, 200, out);
        });

        server.start();
    }

    public void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private boolean checkAuth(HttpExchange ex) throws IOException {
        String expected = panelClient.groupSecret;
        if (expected == null || expected.isBlank()) {
            sendJson(ex, 503, err("Plugin not linked to panel yet"));
            return false;
        }
        String got = ex.getRequestHeaders().getFirst("X-Group-Secret");
        if (got == null || !MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                got.getBytes(StandardCharsets.UTF_8))) {
            sendJson(ex, 401, err("Unauthorized"));
            return false;
        }
        return true;
    }

    private JsonObject readJson(HttpExchange ex) throws IOException {
        try (InputStream is = ex.getRequestBody()) {
            String raw = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            if (raw.isBlank()) return new JsonObject();
            return JsonParser.parseString(raw).getAsJsonObject();
        }
    }

    private void sendJson(HttpExchange ex, int status, JsonObject obj) throws IOException {
        byte[] bytes = gson.toJson(obj).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private String queryParam(String query, String key) {
        if (query == null) return null;
        for (String pair : query.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0 && pair.substring(0, idx).equals(key)) {
                return pair.substring(idx + 1);
            }
        }
        return null;
    }

    private JsonObject ok() {
        JsonObject o = new JsonObject();
        o.addProperty("ok", true);
        return o;
    }

    private JsonObject err(String msg) {
        JsonObject o = new JsonObject();
        o.addProperty("ok", false);
        o.addProperty("error", msg);
        return o;
    }
}
