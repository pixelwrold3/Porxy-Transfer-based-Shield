package com.pixelshield.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Minimal zero-dependency YAML reader/writer for:
 *  - server-setting.yml
 *  - web-connector.yml
 */
public class ConfigManager {
    private final Path dataDir;

    // server-setting.yml
    public String proxyType = "mainproxy"; // mainproxy | backendproxy
    public String pluginBindHost = "0.0.0.0";
    public int pluginPort = 25600;
    public int graceSeconds = 3;
    public int heartbeatSeconds = 15;
    public int syncIntervalSeconds = 5;
    public boolean verifyFailClosed = true;
    public boolean debug = false;
    public List<String> authPassedServers = new ArrayList<>(List.of("lobby"));
    public String transferCommand = "backendproxy";

    // web-connector.yml
    public String webIp = "127.0.0.1";
    public int webPort = 4000;
    public String secret = "PASTE_SECRET_FROM_WEB_PANEL";

    public ConfigManager(Path dataDir) {
        this.dataDir = dataDir;
    }

    public void loadOrCreate() throws IOException {
        Files.createDirectories(dataDir);
        Path serverFile = dataDir.resolve("server-setting.yml");
        Path connectorFile = dataDir.resolve("web-connector.yml");

        if (!Files.exists(serverFile)) {
            Files.writeString(serverFile, defaultServerSettingYaml(), StandardCharsets.UTF_8);
        }
        if (!Files.exists(connectorFile)) {
            Files.writeString(connectorFile, defaultWebConnectorYaml(), StandardCharsets.UTF_8);
        }

        Map<String, String> serverMap = parseSimpleYaml(Files.readAllLines(serverFile, StandardCharsets.UTF_8));
        this.proxyType = serverMap.getOrDefault("proxy-type", "mainproxy").trim().toLowerCase(Locale.ROOT);
        this.pluginBindHost = serverMap.getOrDefault("plugin-bind-host", "0.0.0.0").trim();
        this.pluginPort = parseInt(serverMap.get("plugin-port"), 25600);
        this.graceSeconds = Math.max(1, parseInt(serverMap.get("grace-seconds"), 3));
        this.heartbeatSeconds = Math.max(5, parseInt(serverMap.get("heartbeat-seconds"), 15));
        this.syncIntervalSeconds = Math.max(2, parseInt(serverMap.get("sync-interval-seconds"), 5));
        this.verifyFailClosed = Boolean.parseBoolean(serverMap.getOrDefault("verify-fail-closed", "true"));
        this.debug = Boolean.parseBoolean(serverMap.getOrDefault("debug", "false"));
        this.transferCommand = serverMap.getOrDefault("transfer-command", "backendproxy").trim();

        String serversRaw = serverMap.getOrDefault("auth-passed-servers", "lobby");
        List<String> parsedServers = new ArrayList<>();
        for (String s : serversRaw.split(",")) {
            String trimmed = stripQuotes(s.trim()).toLowerCase(Locale.ROOT);
            if (!trimmed.isEmpty()) parsedServers.add(trimmed);
        }
        if (!parsedServers.isEmpty()) {
            this.authPassedServers = parsedServers;
        }

        Map<String, String> connMap = parseSimpleYaml(Files.readAllLines(connectorFile, StandardCharsets.UTF_8));
        this.webIp = connMap.getOrDefault("web-ip", "127.0.0.1").trim();
        this.webPort = parseInt(connMap.get("web-port"), 4000);
        this.secret = connMap.getOrDefault("secret", "PASTE_SECRET_FROM_WEB_PANEL").trim();
    }

    private String defaultServerSettingYaml() {
        return """
                # Proxy-Transfer Shield - Server Settings
                # proxy-type: "mainproxy" or "backendproxy"
                proxy-type: "mainproxy"

                # Plugin-to-plugin communication listener (supports 0.0.0.0)
                plugin-bind-host: "0.0.0.0"
                plugin-port: 25600

                # Grace window (seconds) during transfer disconnect/reconnect
                grace-seconds: 3

                # Only link players after they enter one of these servers (keeps JPremium untouched!)
                # Comma-separated list, e.g. "lobby, hub, survivals4"
                auth-passed-servers: "lobby, survivals4"

                # Real-time heartbeat to web panel & mutual peer sync interval (seconds)
                heartbeat-seconds: 15
                sync-interval-seconds: 5

                # backendproxy only: kick players if IP + username is not whitelisted
                verify-fail-closed: true

                # Helper command on mainproxy to transfer to the first online backendproxy
                transfer-command: "backendproxy"

                debug: false
                """;
    }

    private String defaultWebConnectorYaml() {
        return """
                # Proxy-Transfer Shield - Web Panel Connector
                # Fill these values from the Web Panel after creating this proxy inside a Group.
                web-ip: "127.0.0.1"
                web-port: 4000
                secret: "PASTE_SECRET_FROM_WEB_PANEL"
                """;
    }

    private Map<String, String> parseSimpleYaml(List<String> lines) {
        Map<String, String> map = new LinkedHashMap<>();
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            int idx = line.indexOf(':');
            if (idx <= 0) continue;
            String key = line.substring(0, idx).trim();
            String value = line.substring(idx + 1).trim();
            // Strip inline comments outside quotes
            if (!value.startsWith("\"") && !value.startsWith("'")) {
                int hash = value.indexOf('#');
                if (hash >= 0) value = value.substring(0, hash).trim();
            }
            map.put(key, stripQuotes(value));
        }
        return map;
    }

    private String stripQuotes(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    private int parseInt(String val, int fallback) {
        if (val == null) return fallback;
        try {
            return Integer.parseInt(val.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    public boolean isMainProxy() {
        return "mainproxy".equalsIgnoreCase(proxyType);
    }

    public boolean isBackendProxy() {
        return "backendproxy".equalsIgnoreCase(proxyType);
    }

    public boolean isAuthPassedServer(String serverName) {
        if (serverName == null) return false;
        return authPassedServers.contains(serverName.toLowerCase(Locale.ROOT));
    }

    public boolean hasConfiguredSecret() {
        return secret != null && !secret.isBlank() && !secret.equals("PASTE_SECRET_FROM_WEB_PANEL");
    }
}
