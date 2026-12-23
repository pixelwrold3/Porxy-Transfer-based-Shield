package com.pixelshield.net;

import com.google.gson.*;
import com.pixelshield.config.ConfigManager;
import com.pixelshield.model.PlayerEntry;
import org.slf4j.Logger;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

public class PanelClient {
    public static class PeerInfo {
        public String id;
        public String name;
        public String type; // mainproxy | backendproxy
        public String host;
        public String bindHost;
        public int pluginPort;
        public List<Integer> runningTcpPorts = new ArrayList<>();
        public List<Integer> runningUdpPorts = new ArrayList<>();
        public boolean online;
    }

    private final ConfigManager config;
    private final Logger logger;
    private final Gson gson = new Gson();
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(4))
            .build();

    public volatile boolean linked = false;
    public volatile String groupId = "";
    public volatile String groupName = "";
    public volatile String groupSecret = "";
    public volatile String selfName = "";
    public volatile String firewallDriver = "unknown";
    public final List<PeerInfo> peers = new CopyOnWriteArrayList<>();

    public PanelClient(ConfigManager config, Logger logger) {
        this.config = config;
        this.logger = logger;
    }

    private String baseUrl() {
        return "http://" + config.webIp + ":" + config.webPort;
    }

    public JsonObject link() throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty("version", "1.0.0");
        body.addProperty("pluginPort", config.pluginPort);
        body.addProperty("proxyType", config.proxyType);

        JsonObject res = postJson("/v1/plugin/link", body);
        if (res != null && res.has("ok") && res.get("ok").getAsBoolean()) {
            this.linked = true;
            this.firewallDriver = getStr(res, "firewallDriver", "unknown");
            updateGroupMetadata(res);
        }
        return res;
    }

    public JsonObject heartbeat(int playerCount, Collection<PlayerEntry> activePlayers) throws Exception {
        return heartbeat(playerCount, activePlayers, Collections.emptyList());
    }

    public JsonObject heartbeat(int playerCount, Collection<PlayerEntry> activePlayers, Collection<JsonObject> onlinePlayers) throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty("playerCount", playerCount);

        JsonArray arr = new JsonArray();
        for (PlayerEntry p : activePlayers) {
            JsonObject o = new JsonObject();
            o.addProperty("uuid", p.uuid);
            o.addProperty("username", p.username);
            o.addProperty("ip", p.ip);
            o.addProperty("state", p.state);
            arr.add(o);
        }
        body.add("activePlayers", arr);

        JsonArray onlineArr = new JsonArray();
        if (onlinePlayers != null) {
            for (JsonObject o : onlinePlayers) onlineArr.add(o);
        }
        body.add("onlinePlayers", onlineArr);

        JsonObject res = postJson("/v1/plugin/heartbeat", body);
        if (res != null && res.has("ok") && res.get("ok").getAsBoolean()) {
            this.linked = true;
            updateGroupMetadata(res);
        }
        return res;
    }

    public void pushPresence(String action, String uuid, String username) {
        try {
            JsonObject body = new JsonObject();
            body.addProperty("action", action);
            body.addProperty("uuid", uuid);
            body.addProperty("username", username);
            postJson("/v1/plugin/presence", body);
        } catch (Exception e) {
            logger.warn("[ProxyShield] pushPresence({}) failed for {}: {}", action, username, e.getMessage());
        }
    }

    public JsonObject checkOnlineInPanel(String targetType, String username, String uuid) {
        try {
            String qs = "type=" + encode(targetType) + "&username=" + encode(username) + "&uuid=" + encode(uuid);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl() + "/v1/plugin/is-online?" + qs))
                    .timeout(Duration.ofSeconds(3))
                    .header("X-Shield-Secret", config.secret)
                    .GET()
                    .build();
            HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() == 200) {
                return JsonParser.parseString(res.body()).getAsJsonObject();
            }
            logger.warn("[ProxyShield] /v1/plugin/is-online returned HTTP {} (make sure Web Panel is updated & restarted!)", res.statusCode());
        } catch (Exception e) {
            logger.warn("[ProxyShield] /v1/plugin/is-online failed: {}", e.getMessage());
        }
        return null;
    }

    public void whitelist(String ip, String uuid, String username, String state) {
        try {
            JsonObject body = new JsonObject();
            body.addProperty("ip", ip);
            body.addProperty("uuid", uuid);
            body.addProperty("username", username);
            body.addProperty("state", state);
            postJson("/v1/plugin/whitelist", body);
        } catch (Exception ignored) {
        }
    }

    public void unwhitelist(String ip, String uuid, String username, String reason) {
        try {
            JsonObject body = new JsonObject();
            body.addProperty("ip", ip);
            body.addProperty("uuid", uuid);
            body.addProperty("username", username);
            body.addProperty("reason", reason);
            postJson("/v1/plugin/unwhitelist", body);
        } catch (Exception ignored) {
        }
    }

    public void pushLog(String level, String tag, String message) {
        try {
            JsonObject body = new JsonObject();
            body.addProperty("level", level);
            body.addProperty("tag", tag);
            body.addProperty("message", message);
            postJson("/v1/plugin/log", body);
        } catch (Exception ignored) {
        }
    }

    public void disconnect() {
        try {
            postJson("/v1/plugin/disconnect", new JsonObject());
        } catch (Exception ignored) {
        }
    }

    public void registerTransferToken(String token, String ip, String uuid, String username, int ttlSeconds) {
        try {
            JsonObject body = new JsonObject();
            body.addProperty("token", token);
            body.addProperty("ip", ip);
            body.addProperty("uuid", uuid);
            body.addProperty("username", username);
            body.addProperty("ttlSeconds", ttlSeconds);
            postJson("/v1/plugin/transfer-token", body);
        } catch (Exception ignored) {
        }
    }

    public JsonObject verifyPlayer(String ip, String username, String uuid) {
        return verifyPlayer(ip, username, uuid, null);
    }

    public JsonObject verifyPlayer(String ip, String username, String uuid, String token) {
        try {
            String qs = "ip=" + encode(ip) + "&username=" + encode(username) + "&uuid=" + encode(uuid);
            if (token != null && !token.isBlank()) {
                qs += "&token=" + encode(token);
            }
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl() + "/v1/plugin/verify?" + qs))
                    .timeout(Duration.ofSeconds(2))
                    .header("X-Shield-Secret", config.secret)
                    .GET()
                    .build();
            HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() == 200) {
                return JsonParser.parseString(res.body()).getAsJsonObject();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private String encode(String s) {
        if (s == null) return "";
        return java.net.URLEncoder.encode(s, java.nio.charset.StandardCharsets.UTF_8);
    }

    public boolean callPeerPost(PeerInfo peer, String path, JsonObject body) {
        if (peer == null || peer.host == null || peer.host.isBlank() || peer.pluginPort <= 0) return false;
        try {
            String url = "http://" + peer.host + ":" + peer.pluginPort + path;
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofMillis(1500))
                    .header("Content-Type", "application/json")
                    .header("X-Group-Secret", groupSecret)
                    .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body)))
                    .build();
            HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
            return res.statusCode() >= 200 && res.statusCode() < 300;
        } catch (Exception e) {
            return false;
        }
    }

    public Boolean callPeerHasPlayer(PeerInfo peer, String uuid) {
        return callPeerHasPlayer(peer, uuid, null, false);
    }

    public Boolean callPeerHasPlayer(PeerInfo peer, String uuid, String username, boolean strict) {
        if (peer == null || peer.host == null || peer.host.isBlank() || peer.pluginPort <= 0) return null;
        try {
            String qs = "uuid=" + encode(uuid);
            if (username != null && !username.isBlank()) {
                qs += "&username=" + encode(username);
            }
            if (strict) {
                qs += "&strict=true";
            }
            String url = "http://" + peer.host + ":" + peer.pluginPort + "/peer/has-player?" + qs;
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofMillis(1500))
                    .header("X-Group-Secret", groupSecret)
                    .GET()
                    .build();
            HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() == 200) {
                JsonObject obj = JsonParser.parseString(res.body()).getAsJsonObject();
                return obj.has("present") && obj.get("present").getAsBoolean();
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    public List<PeerInfo> getPeersByType(String type) {
        List<PeerInfo> out = new ArrayList<>();
        for (PeerInfo p : peers) {
            if (type.equalsIgnoreCase(p.type)) out.add(p);
        }
        return out;
    }

    private JsonObject postJson(String path, JsonObject body) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl() + path))
                .timeout(Duration.ofSeconds(6))
                .header("Content-Type", "application/json")
                .header("X-Shield-Secret", config.secret)
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body)))
                .build();
        HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (res.statusCode() >= 200 && res.statusCode() < 300) {
            return JsonParser.parseString(res.body()).getAsJsonObject();
        }
        throw new RuntimeException("Panel API " + path + " returned HTTP " + res.statusCode() + ": " + res.body());
    }

    private void updateGroupMetadata(JsonObject res) {
        this.groupId = getStr(res, "groupId", this.groupId);
        this.groupName = getStr(res, "groupName", this.groupName);
        this.groupSecret = getStr(res, "groupSecret", this.groupSecret);

        if (res.has("self") && res.get("self").isJsonObject()) {
            JsonObject self = res.getAsJsonObject("self");
            this.selfName = getStr(self, "name", this.selfName);
        }

        if (res.has("peers") && res.get("peers").isJsonArray()) {
            List<PeerInfo> next = new ArrayList<>();
            for (JsonElement el : res.getAsJsonArray("peers")) {
                if (!el.isJsonObject()) continue;
                JsonObject obj = el.getAsJsonObject();
                PeerInfo p = new PeerInfo();
                p.id = getStr(obj, "id", "");
                p.name = getStr(obj, "name", "");
                p.type = getStr(obj, "type", "");
                p.host = getStr(obj, "host", "");
                p.bindHost = getStr(obj, "bindHost", "");
                p.pluginPort = obj.has("pluginPort") ? obj.get("pluginPort").getAsInt() : 0;
                p.online = obj.has("online") && obj.get("online").getAsBoolean();
                if (obj.has("runningTcpPorts") && obj.get("runningTcpPorts").isJsonArray()) {
                    for (JsonElement pe : obj.getAsJsonArray("runningTcpPorts")) {
                        p.runningTcpPorts.add(pe.getAsInt());
                    }
                }
                if (obj.has("runningUdpPorts") && obj.get("runningUdpPorts").isJsonArray()) {
                    for (JsonElement pe : obj.getAsJsonArray("runningUdpPorts")) {
                        p.runningUdpPorts.add(pe.getAsInt());
                    }
                }
                next.add(p);
            }
            peers.clear();
            peers.addAll(next);
        }
    }

    private String getStr(JsonObject obj, String key, String def) {
        return obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : def;
    }
}
