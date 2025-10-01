package com.example.kms;

import org.apache.commons.codec.binary.Base64;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * 客户端验签服务 - 使用从KMS获取的公钥进行本地验签
 * 支持PSS填充的RSA验签
 */
public class ClientVerificationService {
    private static final Logger logger = LoggerFactory.getLogger(ClientVerificationService.class);
    private PublicKey publicKey;
    
    static {
        // 添加Bouncy Castle Provider以支持PSS
        Security.addProvider(new BouncyCastleProvider());
    }
    
    public ClientVerificationService() {
    }
    
    /**
     * 从文件加载公钥
     */
    public void setPublicKeyFromFile(String filePath) {
        try {
            this.publicKey = PublicKeyManager.loadPublicKeyAutoDetect(filePath);
            logger.info("Public key loaded from file: {}", filePath);
        } catch (Exception e) {
            logger.error("Error loading public key from file", e);
            throw new RuntimeException("Failed to load public key from file", e);
        }
    }

    /**
     * 使用指定的哈希算法验证签名
     * 
     * @param message 原始消息
     * @param signatureBase64 Base64编码的签名
     * @param hashAlgorithm 哈希算法 (如 "SHA-256", "SHA-384", "SHA-512")
     * @return 验证是否成功
     */
    public boolean verifySignatureWithAlgorithm(String message, String signatureBase64, String hashAlgorithm) {
        try {
            // 解码签名
            byte[] signature = Base64.decodeBase64(signatureBase64);
            byte[] messageBytes = message.getBytes(StandardCharsets.UTF_8);
            
            // 打印调试信息
            logger.info("Verifying with hash algorithm: {}", hashAlgorithm);
            
            // 根据哈希算法设置PSS参数
            int saltLength;
            String mgfAlgorithm;
            MGF1ParameterSpec mgfSpec;
            
            switch (hashAlgorithm) {
                case "SHA-256":
                    saltLength = 32;
                    mgfAlgorithm = "SHA-256";
                    mgfSpec = MGF1ParameterSpec.SHA256;
                    break;
                case "SHA-384":
                    saltLength = 48;
                    mgfAlgorithm = "SHA-384";
                    mgfSpec = MGF1ParameterSpec.SHA384;
                    break;
                case "SHA-512":
                    saltLength = 64;
                    mgfAlgorithm = "SHA-512";
                    mgfSpec = MGF1ParameterSpec.SHA512;
                    break;
                default:
                    throw new IllegalArgumentException("Unsupported hash algorithm: " + hashAlgorithm);
            }
            
            // PSS验证参数
            PSSParameterSpec pssSpec = new PSSParameterSpec(
                hashAlgorithm,      // 哈希算法
                "MGF1",             // MGF算法  
                mgfSpec,            // MGF参数
                saltLength,         // salt长度 = 哈希长度
                1                   // trailer
            );
            
            Signature verifier = Signature.getInstance("RSASSA-PSS");
            verifier.setParameter(pssSpec);
            verifier.initVerify(publicKey);
            verifier.update(messageBytes);
            boolean isValid = verifier.verify(signature);
            
            logger.info("PSS verification with {} result: {}", hashAlgorithm, isValid ? "SUCCESS" : "FAILED");
            return isValid;
            
        } catch (Exception e) {
            logger.error("Error verifying signature with algorithm: " + hashAlgorithm, e);
            return false;
        }
    }

    /**
     * 从字节数组加载公钥
     */
    private PublicKey loadPublicKey(byte[] publicKeyBytes) throws Exception {
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePublic(keySpec);
    }
}