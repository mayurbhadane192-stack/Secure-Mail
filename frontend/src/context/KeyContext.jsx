import React, { createContext, useContext, useState, useEffect } from 'react';
import api from '../services/api';
import { 
  generateRSAOAEPKeyPair, 
  generateRSAPSSKeyPair, 
  exportPublicKeyToPEM, 
  exportPrivateKeyToPEM,
  computeKeyFingerprint,
  exportEncryptedPrivateKeyBackup,
  importEncryptedPrivateKeyBackup
} from '../crypto/webCrypto';
import { useAuth } from './AuthContext';

const KeyContext = createContext(null);

const getLocalKeyStorageName = (email) => `securemail_local_keys_${email.toLowerCase()}`;

export function KeyProvider({ children }) {
  const { user, isAuthenticated } = useAuth();
  const [hasServerKeys, setHasServerKeys] = useState(false);
  const [serverKeyInfo, setServerKeyInfo] = useState(null);
  const [keysUnlocked, setKeysUnlocked] = useState(false);
  const [privateKeys, setPrivateKeys] = useState(null);
  const [keyMismatch, setKeyMismatch] = useState(false);
  const [loading, setLoading] = useState(false);

  const buildPrivateBundle = async (encKey, sigKey, pubEncPem, pubSigPem, fingerprint) => {
    const privEncPem = await exportPrivateKeyToPEM(encKey);
    const privSigPem = await exportPrivateKeyToPEM(sigKey);
    return {
      encKey,
      sigKey,
      pubEncPem,
      pubSigPem,
      privEncPem,
      privSigPem,
      fingerprint
    };
  };

  const persistKeysLocally = async (email, bundle) => {
    if (!email || !bundle) return;
    const jwkEnc = await window.crypto.subtle.exportKey('jwk', bundle.encKey);
    const jwkSig = await window.crypto.subtle.exportKey('jwk', bundle.sigKey);
    localStorage.setItem(
      getLocalKeyStorageName(email),
      JSON.stringify({
        jwkEnc,
        jwkSig,
        pubEncPem: bundle.pubEncPem,
        pubSigPem: bundle.pubSigPem,
        fingerprint: bundle.fingerprint,
        savedAt: new Date().toISOString()
      })
    );
  };

  const loadKeysFromLocalStorage = async (email) => {
    if (!email || !window.crypto?.subtle) return null;
    const raw = localStorage.getItem(getLocalKeyStorageName(email));
    if (!raw) return null;

    const stored = JSON.parse(raw);
    const encKey = await window.crypto.subtle.importKey(
      'jwk',
      stored.jwkEnc,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['decrypt']
    );
    const sigKey = await window.crypto.subtle.importKey(
      'jwk',
      stored.jwkSig,
      { name: 'RSA-PSS', hash: 'SHA-256' },
      true,
      ['sign']
    );

    return await buildPrivateBundle(
      encKey,
      sigKey,
      stored.pubEncPem,
      stored.pubSigPem,
      stored.fingerprint
    );
  };

  // Load server key status and auto-restore local keys when authenticated
  useEffect(() => {
    if (!isAuthenticated || !user?.email) {
      setHasServerKeys(false);
      setServerKeyInfo(null);
      setKeysUnlocked(false);
      setPrivateKeys(null);
      setKeyMismatch(false);
      return;
    }

    const initKeys = async () => {
      let activeServerKey = null;
      try {
        const res = await api.get('/keys/my-keys');
        if (res.data.active_key) {
          activeServerKey = res.data.active_key;
          setHasServerKeys(true);
          setServerKeyInfo(activeServerKey);
        } else {
          setHasServerKeys(false);
          setServerKeyInfo(null);
        }
      } catch (err) {
        console.error('Failed to load server keys', err);
      }

      try {
        const localBundle = await loadKeysFromLocalStorage(user.email);
        if (localBundle) {
          setPrivateKeys(localBundle);
          setKeysUnlocked(true);
          setKeyMismatch(
            Boolean(activeServerKey && activeServerKey.fingerprint !== localBundle.fingerprint)
          );
        } else {
          setPrivateKeys(null);
          setKeysUnlocked(false);
          setKeyMismatch(false);
        }
      } catch (err) {
        console.error('Failed to restore local private keys', err);
        setPrivateKeys(null);
        setKeysUnlocked(false);
      }
    };

    initKeys();
  }, [isAuthenticated, user?.email]);

  // Generate fresh RSA key pairs in browser and publish public keys to server
  const generateAndPublishNewKeys = async (modulusLength = 2048) => {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('Web Crypto API is unavailable. Open SecureMail on http://localhost:5173 or HTTPS.');
    }

    setLoading(true);
    try {
      // 1. Generate RSA-OAEP key pair for encryption
      const rsaOaepPair = await generateRSAOAEPKeyPair(modulusLength);
      // 2. Generate RSA-PSS key pair for signatures
      const rsaPssPair = await generateRSAPSSKeyPair(modulusLength);

      // 3. Export public keys to standard SPKI PEM
      const pubEncPem = await exportPublicKeyToPEM(rsaOaepPair.publicKey);
      const pubSigPem = await exportPublicKeyToPEM(rsaPssPair.publicKey);

      // 4. Compute SHA-256 fingerprint
      const fingerprint = await computeKeyFingerprint(pubEncPem);

      // 5. Publish public keys to Flask backend
      const res = await api.post('/keys/generate', {
        public_encryption_key: pubEncPem,
        public_signing_key: pubSigPem,
        fingerprint: fingerprint
      });

      // 6. Export private keys to PKCS#8 PEM and persist locally in browser (never sent to server)
      const privateBundle = await buildPrivateBundle(
        rsaOaepPair.privateKey,
        rsaPssPair.privateKey,
        pubEncPem,
        pubSigPem,
        fingerprint
      );

      if (user?.email) {
        await persistKeysLocally(user.email, privateBundle);
      }

      setPrivateKeys(privateBundle);
      setKeysUnlocked(true);
      setHasServerKeys(true);
      setServerKeyInfo(res.data.key);
      setKeyMismatch(false);

      return {
        success: true,
        fingerprint,
        version: res.data.key.key_version
      };
    } catch (err) {
      console.error('Key generation failed', err);
      throw err;
    } finally {
      setLoading(false);
    }
  };

  // Export encrypted backup file (.securekey)
  const downloadEncryptedBackup = async (passphrase) => {
    if (!privateKeys) {
      throw new Error('No private keys currently unlocked in memory to export.');
    }
    const jwkEnc = await window.crypto.subtle.exportKey('jwk', privateKeys.encKey);
    const jwkSig = await window.crypto.subtle.exportKey('jwk', privateKeys.sigKey);

    const keysToBackup = {
      jwkEnc,
      jwkSig,
      pubEncPem: privateKeys.pubEncPem,
      pubSigPem: privateKeys.pubSigPem,
      fingerprint: privateKeys.fingerprint,
      userEmail: user?.email
    };

    return await exportEncryptedPrivateKeyBackup(keysToBackup, passphrase);
  };

  // Import backup and unlock keys
  const importBackupFile = async (jsonString, passphrase) => {
    setLoading(true);
    try {
      const decrypted = await importEncryptedPrivateKeyBackup(jsonString, passphrase);
      
      const encKey = await window.crypto.subtle.importKey(
        'jwk',
        decrypted.jwkEnc,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        true,
        ['decrypt']
      );

      const sigKey = await window.crypto.subtle.importKey(
        'jwk',
        decrypted.jwkSig,
        { name: 'RSA-PSS', hash: 'SHA-256' },
        true,
        ['sign']
      );

      const privateBundle = await buildPrivateBundle(
        encKey,
        sigKey,
        decrypted.pubEncPem,
        decrypted.pubSigPem,
        decrypted.fingerprint
      );

      if (user?.email) {
        await persistKeysLocally(user.email, privateBundle);
      }

      setPrivateKeys(privateBundle);
      setKeysUnlocked(true);
      setKeyMismatch(
        Boolean(serverKeyInfo && serverKeyInfo.fingerprint !== decrypted.fingerprint)
      );
      return { success: true, fingerprint: decrypted.fingerprint };
    } catch (err) {
      console.error('Import failed', err);
      throw err;
    } finally {
      setLoading(false);
    }
  };

  const clearLocalKeys = () => {
    if (user?.email) {
      localStorage.removeItem(getLocalKeyStorageName(user.email));
    }
    setPrivateKeys(null);
    setKeysUnlocked(false);
    setKeyMismatch(false);
  };

  return (
    <KeyContext.Provider value={{
      hasServerKeys,
      serverKeyInfo,
      keysUnlocked,
      privateKeys,
      keyMismatch,
      loading,
      generateAndPublishNewKeys,
      downloadEncryptedBackup,
      importBackupFile,
      clearLocalKeys
    }}>
      {children}
    </KeyContext.Provider>
  );
}

export const useKeys = () => useContext(KeyContext);
