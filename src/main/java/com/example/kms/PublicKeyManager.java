package com.example.kms;

import org.apache.commons.codec.binary.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;

/**
 * 公钥管理器 - 处理公钥的导出、保存和加载
 * 支持多种格式：PEM、DER、Base64
 */
public class PublicKeyManager {
    private static final Logger logger = LoggerFactory.getLogger(PublicKeyManager.class);
    
    /**
     * 从KMS响应导出公钥到文件
     */
    public static void exportPublicKeyFromKms(GetPublicKeyResponse kmsResponse, String filePath, KeyFormat format) {
        try {
            byte[] publicKeyBytes = kmsResponse.publicKey().asByteArray();
            String keyId = kmsResponse.keyId();
            
            exportPublicKey(publicKeyBytes, filePath, format, keyId);
            
        } catch (Exception e) {
            logger.error("Error exporting public key from KMS", e);
            throw new RuntimeException("Failed to export public key", e);
        }
    }
    
    /**
     * 导出公钥到文件
     */
    public static void exportPublicKey(byte[] publicKeyBytes, String filePath, KeyFormat format, String keyId) {
        try {
            Path path = Paths.get(filePath);
            
            // 创建目录（如果不存在）
            if (path.getParent() != null) {
                Files.createDirectories(path.getParent());
            }
            
            switch (format) {
                case PEM:
                    exportAsPem(publicKeyBytes, filePath, keyId);
                    break;
                case DER:
                    exportAsDer(publicKeyBytes, filePath);
                    break;
                case BASE64:
                    exportAsBase64(publicKeyBytes, filePath, keyId);
                    break;
                default:
                    throw new IllegalArgumentException("Unsupported format: " + format);
            }
            
            logger.info("Public key exported to {} in {} format", filePath, format);
            
        } catch (Exception e) {
            logger.error("Error exporting public key", e);
            throw new RuntimeException("Failed to export public key", e);
        }
    }
    
    /**
     * 导出为PEM格式（标准的公钥格式，包含头尾标记）
     */
    private static void exportAsPem(byte[] publicKeyBytes, String filePath, String keyId) throws IOException {
        String base64 = Base64.encodeBase64String(publicKeyBytes);
        
        // 将Base64字符串按64字符换行（PEM标准）
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN PUBLIC KEY-----\n");
        if (keyId != null && !keyId.isEmpty()) {
            pem.append("# Key ID: ").append(keyId).append("\n");
        }
        
        for (int i = 0; i < base64.length(); i += 64) {
            int end = Math.min(i + 64, base64.length());
            pem.append(base64, i, end).append("\n");
        }
        pem.append("-----END PUBLIC KEY-----\n");
        
        Files.write(Paths.get(filePath), pem.toString().getBytes());
        logger.info("Exported public key in PEM format to {}", filePath);
    }
    
    /**
     * 导出为DER格式（二进制格式）
     */
    private static void exportAsDer(byte[] publicKeyBytes, String filePath) throws IOException {
        Files.write(Paths.get(filePath), publicKeyBytes);
        logger.info("Exported public key in DER format to {}", filePath);
    }
    
    /**
     * 导出为Base64格式（纯Base64文本）
     */
    private static void exportAsBase64(byte[] publicKeyBytes, String filePath, String keyId) throws IOException {
        StringBuilder content = new StringBuilder();
        if (keyId != null && !keyId.isEmpty()) {
            content.append("# AWS KMS Key ID: ").append(keyId).append("\n");
            content.append("# Format: Base64 encoded X.509 SubjectPublicKeyInfo\n");
        }
        content.append(Base64.encodeBase64String(publicKeyBytes));
        
        Files.write(Paths.get(filePath), content.toString().getBytes());
        logger.info("Exported public key in Base64 format to {}", filePath);
    }
    
    /**
     * 从文件加载公钥
     */
    public static PublicKey loadPublicKey(String filePath, KeyFormat format) {
        try {
            byte[] keyBytes = Files.readAllBytes(Paths.get(filePath));
            
            byte[] publicKeyBytes;
            switch (format) {
                case PEM:
                    publicKeyBytes = parsePem(new String(keyBytes));
                    break;
                case DER:
                    publicKeyBytes = keyBytes;
                    break;
                case BASE64:
                    publicKeyBytes = parseBase64(new String(keyBytes));
                    break;
                default:
                    throw new IllegalArgumentException("Unsupported format: " + format);
            }
            
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            PublicKey publicKey = keyFactory.generatePublic(keySpec);
            
            logger.info("Loaded public key from {} in {} format", filePath, format);
            return publicKey;
            
        } catch (Exception e) {
            logger.error("Error loading public key from file", e);
            throw new RuntimeException("Failed to load public key", e);
        }
    }
    
    /**
     * 自动检测格式并加载公钥
     */
    public static PublicKey loadPublicKeyAutoDetect(String filePath) {
        try {
            String content = new String(Files.readAllBytes(Paths.get(filePath)));
            
            KeyFormat format;
            if (content.contains("-----BEGIN PUBLIC KEY-----")) {
                format = KeyFormat.PEM;
            } else if (content.startsWith("#") || !content.contains("-----")) {
                // 如果有注释或者没有PEM标记，尝试作为Base64
                format = KeyFormat.BASE64;
            } else {
                // 否则尝试作为DER（二进制）
                format = KeyFormat.DER;
            }
            
            logger.info("Auto-detected format: {} for file {}", format, filePath);
            return loadPublicKey(filePath, format);
            
        } catch (Exception e) {
            logger.error("Error auto-detecting and loading public key", e);
            throw new RuntimeException("Failed to load public key", e);
        }
    }
    
    /**
     * 解析PEM格式
     */
    private static byte[] parsePem(String pem) {
        // 移除PEM头尾和注释
        String base64 = pem
            .replaceAll("-----BEGIN PUBLIC KEY-----", "")
            .replaceAll("-----END PUBLIC KEY-----", "")
            .replaceAll("#[^\n]*\n", "")  // 移除注释行
            .replaceAll("\\s", "");  // 移除所有空白字符
        
        return Base64.decodeBase64(base64);
    }
    
    /**
     * 解析Base64格式
     */
    private static byte[] parseBase64(String content) {
        // 移除可能的注释行
        String[] lines = content.split("\n");
        StringBuilder base64 = new StringBuilder();
        
        for (String line : lines) {
            if (!line.trim().startsWith("#") && !line.trim().isEmpty()) {
                base64.append(line.trim());
            }
        }
        
        return Base64.decodeBase64(base64.toString());
    }
    
    /**
     * 获取公钥信息
     */
    public static String getPublicKeyInfo(PublicKey publicKey) {
        if (publicKey instanceof RSAPublicKey) {
            RSAPublicKey rsaKey = (RSAPublicKey) publicKey;
            return String.format("RSA Public Key:\n" +
                    "  Algorithm: %s\n" +
                    "  Format: %s\n" +
                    "  Key Size: %d bits\n" +
                    "  Modulus: %s...\n" +
                    "  Exponent: %s",
                    publicKey.getAlgorithm(),
                    publicKey.getFormat(),
                    rsaKey.getModulus().bitLength(),
                    rsaKey.getModulus().toString(16).substring(0, 32),
                    rsaKey.getPublicExponent().toString());
        }
        return "Public Key: " + publicKey.getAlgorithm();
    }
    
    /**
     * 批量导出公钥到多种格式
     */
    public static void exportToAllFormats(GetPublicKeyResponse kmsResponse, String baseDir) {
        String keyId = kmsResponse.keyId();
        String safeKeyId = keyId.replaceAll("[^a-zA-Z0-9-_]", "_");
        
        try {
            // 创建目录
            Path dirPath = Paths.get(baseDir, safeKeyId);
            Files.createDirectories(dirPath);
            
            // 导出所有格式
            exportPublicKeyFromKms(kmsResponse, 
                dirPath.resolve("public_key.pem").toString(), KeyFormat.PEM);
            exportPublicKeyFromKms(kmsResponse, 
                dirPath.resolve("public_key.der").toString(), KeyFormat.DER);
            exportPublicKeyFromKms(kmsResponse, 
                dirPath.resolve("public_key.base64").toString(), KeyFormat.BASE64);
            
            // 创建README文件
            String readme = String.format(
                "AWS KMS Public Key Export\n" +
                "========================\n\n" +
                "Key ID: %s\n" +
                "Export Time: %s\n\n" +
                "Files:\n" +
                "- public_key.pem: PEM format (text, with headers)\n" +
                "- public_key.der: DER format (binary)\n" +
                "- public_key.base64: Base64 format (text, no headers)\n\n" +
                "Usage:\n" +
                "- PEM format is most commonly used and human-readable\n" +
                "- DER format is compact binary format\n" +
                "- Base64 format is useful for configuration files\n",
                keyId, new java.util.Date()
            );
            
            Files.write(dirPath.resolve("README.txt"), readme.getBytes());
            
            logger.info("Exported public key to all formats in directory: {}", dirPath);
            
        } catch (Exception e) {
            logger.error("Error exporting to all formats", e);
            throw new RuntimeException("Failed to export public key", e);
        }
    }
    
    /**
     * 公钥格式枚举
     */
    public enum KeyFormat {
        PEM("pem"),      // PEM格式（带头尾标记）
        DER("der"),      // DER二进制格式
        BASE64("base64"); // 纯Base64文本
        
        private final String extension;
        
        KeyFormat(String extension) {
            this.extension = extension;
        }
        
        public String getExtension() {
            return extension;
        }
        
        public static KeyFormat fromExtension(String filename) {
            String ext = filename.substring(filename.lastIndexOf('.') + 1).toLowerCase();
            for (KeyFormat format : values()) {
                if (format.extension.equals(ext)) {
                    return format;
                }
            }
            // 默认返回PEM
            return PEM;
        }
    }
}