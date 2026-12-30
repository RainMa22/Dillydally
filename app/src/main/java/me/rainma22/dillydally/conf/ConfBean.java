package me.rainma22.dillydally.conf;

import java.util.List;
import java.util.Map;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONObject;
import org.json.JSONPropertyIgnore;

import com.sun.net.httpserver.HttpHandler;

import me.rainma22.dillydally.abstracts.Bean;
import me.rainma22.dillydally.exceptions.InvalidExtensionException;
import me.rainma22.dillydally.exceptions.InvalidLayoutException;
import me.rainma22.dillydally.exceptions.InvalidNamespaceException;
import me.rainma22.dillydally.handler.HandlerRegistry;

/**
 *
 */
public class ConfBean extends Bean {
    private static final Logger LOGGER = LogManager.getLogger();
    public static final String SELF_SIGN = "self-sign";
    private int httpPort = 80;
    private boolean doHttps = true;
    private int httpsPort = 443;
    private String serverUrl = SELF_SIGN;
    private Map<String, Object> http = HandlerLayoutLoader.DEFAULT_LAYOUT;
    private Map<String, Object> https = HandlerLayoutLoader.DEFAULT_LAYOUT;
    private Map<String, List<String>> extensionNamespaces = Map.of("default", List.of());
    private List<String> enabledExtensions = List.of();
    private ExtensionLoader _extensionLoader = null;
    private HandlerLayoutLoader _layoutLoader = null;
    private List<String> extraCaCerts = List.of();

    public String getServerUrl() {
        return serverUrl;
    }

    public void setServerUrl(String serverUrl) {
        this.serverUrl = serverUrl;
    }

    private SSLCertificateConfBean sslCertificateConf = new SSLCertificateConfBean();

    private List<String> domains = List.of(
            "localhost");

    public int getHttpPort() {
        return httpPort;
    }

    public void setHttpPort(int httpPort) {
        this.httpPort = httpPort;
    }

    public int getHttpsPort() {
        return httpsPort;
    }

    public void setHttpsPort(int httpsPort) {
        this.httpsPort = httpsPort;
    }

    public List<String> getDomains() {
        return domains;
    }

    public void setDomains(List<String> domains) {
        this.domains = domains;
    }

    public SSLCertificateConfBean getSslCertificateConf() {
        return sslCertificateConf;
    }

    public void setSslCertificateConf(SSLCertificateConfBean sslCertificateConf) {
        this.sslCertificateConf = sslCertificateConf;
    }

    public boolean isDoHttps() {
        return doHttps;
    }

    public void setDoHttps(boolean doHttps) {
        this.doHttps = doHttps;
    }

    public Map<String, Object> getHttp() {
        return http;
    }

    public void setHttp(Map<String, Object> http) {
        this.http = http;
    }

    public Map<String, Object> getHttps() {
        return https;
    }

    public void setHttps(Map<String, Object> https) {
        this.https = https;
    }

    @JSONPropertyIgnore
    private HandlerLayoutLoader getLayoutLoader() {
        if (_layoutLoader == null) {
            HandlerRegistry registry = new HandlerRegistry();
            var extensionLoader = getExtensionLoader();
            int nLoaded = 0;
            for (String extensionName : enabledExtensions) {
                try {
                    extensionLoader.load(extensionName, registry);
                    nLoaded++;
                } catch (ClassNotFoundException | InvalidExtensionException | InvalidNamespaceException e) {
                    LOGGER.error("Error when loading " + extensionName + ": ", e);
                }
            }
            LOGGER.info("Loaded {} out of {} requested extensions.", nLoaded, enabledExtensions.size());
            _layoutLoader = new HandlerLayoutLoader(registry);
        }
        return _layoutLoader;
    }

    @JSONPropertyIgnore
    public Map<String, HttpHandler> getHttpHandlerLayout() throws InvalidLayoutException {
        return getLayoutLoader().fromJson(new JSONObject(http));
    }

    @JSONPropertyIgnore
    public Map<String, HttpHandler> getHttpsHandlerLayout() throws InvalidLayoutException {
        return getLayoutLoader().fromJson(new JSONObject(https));
    }

    public static String getSelfSign() {
        return SELF_SIGN;
    }

    public Map<String, List<String>> getExtensionNamespaces() {
        return extensionNamespaces;
    }

    public void setExtensionNamespaces(Map<String, List<String>> extensions) {
        this.extensionNamespaces = extensions;
        if (_extensionLoader != null) {
            try {
                _extensionLoader.close();
            } catch (Exception e) {
                LOGGER.error("Error when freeing extensionLoader", e);
            }
        }
        _extensionLoader = null;
        _layoutLoader = null;
    }

    @JSONPropertyIgnore
    private ExtensionLoader getExtensionLoader() {
        if (_extensionLoader == null) {
            _extensionLoader = new ExtensionLoader(extensionNamespaces);
        }
        return _extensionLoader;
    }

    public List<String> getEnabledExtensions() {
        return enabledExtensions;
    }

    public void setEnabledExtensions(List<String> enabledExtensions) {
        this.enabledExtensions = enabledExtensions;
        _layoutLoader = null;
    }

    public List<String> getExtraCaCerts() {
        return extraCaCerts;
    }

    public void setExtraCaCerts(List<String> extraCaCerts) {
        this.extraCaCerts = extraCaCerts;
    }
}
