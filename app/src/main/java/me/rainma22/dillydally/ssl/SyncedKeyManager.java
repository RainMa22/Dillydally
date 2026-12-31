package me.rainma22.dillydally.ssl;

import java.io.IOException;
import java.net.Socket;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock.ReadLock;
import java.util.concurrent.locks.ReentrantReadWriteLock.WriteLock;
import java.util.function.Supplier;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;

import me.rainma22.dillydally.exceptions.DillyDallyRuntimeException;

/**
 * Thin thread-safe wrapper around X509ExtendedKeyManager using
 * ReentrantReadWriteLocks
 * DillyDallyKeyManager
 */
public class SyncedKeyManager extends X509ExtendedKeyManager {
    private static final int MAX_ALIAS_SIZE = 2;
    private static final String KEY_MANAGER_TYPE = "SunX509";
    private final ReentrantReadWriteLock selfLock = new ReentrantReadWriteLock();
    private final ReadLock selfReadLock = selfLock.readLock();
    private final WriteLock selfWriteLock = selfLock.writeLock();
    private X509ExtendedKeyManager keyManager = null;
    private final KeyStore ks;

    public KeyStore getKeyStore() {
        return ks;
    }

    private final Deque<String> entries = new ArrayDeque<>(MAX_ALIAS_SIZE);

    public SyncedKeyManager() {
        try {
            this.ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, new char[0]);
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KEY_MANAGER_TYPE);
            kmf.init(ks, new char[0]);
            keyManager = (X509ExtendedKeyManager) kmf.getKeyManagers()[0];
        } catch (NoSuchAlgorithmException | UnrecoverableKeyException | KeyStoreException | CertificateException
                | IOException ex) {
            // Assumes that this shouldn't fail.
            throw new DillyDallyRuntimeException("Key Manager Instantiation Failed", ex);
        }
    }

    private <T> T withReadLock(Supplier<T> thunk) {
        selfReadLock.lock();
        try {
            return thunk.get();
        } finally {
            selfReadLock.unlock();
        }
    }

    public void addEntry(String alias, PrivateKey key, X509Certificate[] certs)
            throws KeyStoreException, IllegalArgumentException, NoSuchAlgorithmException, UnrecoverableKeyException {
        selfWriteLock.lock();
        try {
            if (ks.containsAlias(alias)) {
                throw new IllegalArgumentException("Already added %s".formatted(alias));
            }
            ks.setKeyEntry(alias, key, new char[0], certs);

            if (entries.size() == MAX_ALIAS_SIZE) {
                String a = entries.poll();
                if (ks.containsAlias(a)) {
                    ks.deleteEntry(a);
                }
            }
            entries.offer(alias);
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KEY_MANAGER_TYPE);
            kmf.init(ks, new char[0]);
            keyManager = (X509ExtendedKeyManager) kmf.getKeyManagers()[0];
        } finally {
            selfWriteLock.unlock();
        }
    }

    @Override
    public String chooseClientAlias(String[] arg0, Principal[] arg1, Socket arg2) {
        return withReadLock(() -> keyManager.chooseClientAlias(arg0, arg1, arg2));
    }

    @Override
    public String chooseServerAlias(String keyType, Principal[] issuer, Socket sslSocket) {
        return withReadLock(() -> {
            String alias = entries.peekLast();
            var serverAliases = keyManager.getServerAliases(keyType, issuer);
            if (alias != null && serverAliases != null && Set.of(serverAliases).contains(alias)) {
                return alias;
            }
            return keyManager.chooseServerAlias(keyType, issuer, sslSocket);
        });
    }

    @Override
    public X509Certificate[] getCertificateChain(String arg0) {
        return withReadLock(() -> keyManager.getCertificateChain(arg0));
    }

    @Override
    public String[] getClientAliases(String arg0, Principal[] arg1) {
        return withReadLock(() -> keyManager.getClientAliases(arg0, arg1));
    }

    @Override
    public PrivateKey getPrivateKey(String arg0) {
        return withReadLock(() -> keyManager.getPrivateKey(arg0));
    }

    @Override
    public String[] getServerAliases(String arg0, Principal[] arg1) {
        return withReadLock(() -> keyManager.getServerAliases(arg0, arg1));
    }

    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
        return withReadLock(() -> {
            String alias = entries.peekLast();
            var serverAliases = keyManager.getServerAliases(keyType, issuers);
            if (alias != null && serverAliases != null && Set.of(serverAliases).contains(alias)) {
                return alias;
            }
            return keyManager.chooseEngineServerAlias(keyType, issuers, engine);
        });
    }

    @Override
    public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
        return withReadLock(() -> keyManager.chooseEngineClientAlias(keyType, issuers, engine));
    }

}
