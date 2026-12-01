package me.rainma22.dillydally.config;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import me.rainma22.dillydally.abstracts.Bean;

public class PebbleConfigBean extends Bean {
    private PebbleBean pebble = new PebbleBean();

    public PebbleBean getPebble() {
        return pebble;
    }

    public void setPebble(PebbleBean pebble) {
        this.pebble = pebble;
    }

    public static class PebbleBean extends Bean {
        private String listenIpAddress = "localhost";
        private int listenPort = 14000;
        private String managementListenIpAddress = "localhost";
        private int managementListenPort = 15000;
        private String certificate = "cert.pem";
        private String privateKey = "key.pem";
        private int httpPort = 5002;
        private int tlsPort = 5001;
        private String ocspResponderURL = "";
        private boolean externalAccountBindingRequired = false;
        private List<String> domainBlocklist = new ArrayList<>(List.of("blocked-domain.example"));
        private RetryAfterBean retryAfter = new RetryAfterBean();
        private String keyAlgorithm = "ecdsa";
        private Map<String, ProfileBean> profiles = new LinkedHashMap<>(Map.of(
                "default", new ProfileBean("The profile you know and love", 7776000),
                "shortlived", new ProfileBean("A short-lived cert profile, without actual enforcement", 518400)));

        public String getListenAddress() {
            return listenIpAddress + ":" + listenPort;
        }

        public void setListenAddress(String listenAddress) {
            HostPort parsed = parseAddress(listenAddress, listenIpAddress, listenPort);
            this.listenIpAddress = parsed.host();
            this.listenPort = parsed.port();
        }

        public String getManagementListenAddress() {
            return managementListenIpAddress + ":" + managementListenPort;
        }

        public void setManagementListenAddress(String managementListenAddress) {
            HostPort parsed = parseAddress(managementListenAddress, managementListenIpAddress, managementListenPort);
            this.managementListenIpAddress = parsed.host();
            this.managementListenPort = parsed.port();
        }

        private record HostPort(String host, int port) {
        }

        private static HostPort parseAddress(String address, String currentHost, int currentPort) {
            if (address == null) {
                throw new IllegalArgumentException("Address cannot be null");
            }
            String[] parts = address.split(":");
            if (parts.length > 2) {
                throw new IllegalArgumentException("Invalid address format: " + address);
            }
            String host = (parts.length > 0 && !parts[0].isEmpty()) ? parts[0] : currentHost;
            int port = (parts.length > 1 && !parts[1].isEmpty()) ? Integer.parseInt(parts[1]) : currentPort;
            return new HostPort(host, port);
        }

        public String getCertificate() {
            return certificate;
        }

        public void setCertificate(String certificate) {
            this.certificate = certificate;
        }

        public String getPrivateKey() {
            return privateKey;
        }

        public void setPrivateKey(String privateKey) {
            this.privateKey = privateKey;
        }

        public int getHttpPort() {
            return httpPort;
        }

        public void setHttpPort(int httpPort) {
            this.httpPort = httpPort;
        }

        public int getTlsPort() {
            return tlsPort;
        }

        public void setTlsPort(int tlsPort) {
            this.tlsPort = tlsPort;
        }

        public String getOcspResponderURL() {
            return ocspResponderURL;
        }

        public void setOcspResponderURL(String ocspResponderURL) {
            this.ocspResponderURL = ocspResponderURL;
        }

        public boolean isExternalAccountBindingRequired() {
            return externalAccountBindingRequired;
        }

        public void setExternalAccountBindingRequired(boolean externalAccountBindingRequired) {
            this.externalAccountBindingRequired = externalAccountBindingRequired;
        }

        public List<String> getDomainBlocklist() {
            return domainBlocklist;
        }

        public void setDomainBlocklist(List<String> domainBlocklist) {
            this.domainBlocklist = domainBlocklist;
        }

        public RetryAfterBean getRetryAfter() {
            return retryAfter;
        }

        public void setRetryAfter(RetryAfterBean retryAfter) {
            this.retryAfter = retryAfter;
        }

        public String getKeyAlgorithm() {
            return keyAlgorithm;
        }

        public void setKeyAlgorithm(String keyAlgorithm) {
            this.keyAlgorithm = keyAlgorithm;
        }

        public Map<String, ProfileBean> getProfiles() {
            return profiles;
        }

        public void setProfiles(Map<String, ProfileBean> profiles) {
            this.profiles = profiles;
        }
    }

    public static class RetryAfterBean extends Bean {
        private int authz = 3;
        private int order = 5;

        public int getAuthz() {
            return authz;
        }

        public void setAuthz(int authz) {
            this.authz = authz;
        }

        public int getOrder() {
            return order;
        }

        public void setOrder(int order) {
            this.order = order;
        }
    }

    public static class ProfileBean extends Bean {
        private String description;
        private long validityPeriod;

        public ProfileBean() {
        }

        public ProfileBean(String description, long validityPeriod) {
            this.description = description;
            this.validityPeriod = validityPeriod;
        }

        public String getDescription() {
            return description;
        }

        public void setDescription(String description) {
            this.description = description;
        }

        public long getValidityPeriod() {
            return validityPeriod;
        }

        public void setValidityPeriod(long validityPeriod) {
            this.validityPeriod = validityPeriod;
        }
    }
}
