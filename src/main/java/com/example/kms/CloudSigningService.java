package com.example.kms;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.apache.commons.codec.binary.Base64;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * 云端签名服务 - 使用AWS KMS进行签名
 * 实现预哈希 + PSS填充 + RSA签名
 */
public class CloudSigningService {
    private static final Logger logger = LoggerFactory.getLogger(CloudSigningService.class);
    private final KmsClient kmsClient;
    private final String keyId;
    
    // 签名结果类，包含签名和延迟信息
    public static class SigningResult {
        private final String signature;
        private final long latencyMs;
        
        public SigningResult(String signature, long latencyMs) {
            this.signature = signature;
            this.latencyMs = latencyMs;
        }
        
        public String getSignature() { return signature; }
        public long getLatencyMs() { return latencyMs; }
    }
    
    // KMS签名结果类（内部使用）
    private static class KmsSigningResult {
        private final byte[] signature;
        private final long latencyMs;
        
        public KmsSigningResult(byte[] signature, long latencyMs) {
            this.signature = signature;
            this.latencyMs = latencyMs;
        }
    }
    
    public CloudSigningService(Region region, String keyId) {
        this.kmsClient = KmsClient.builder()
                .region(region)
                .build();
        this.keyId = keyId;
    }
    
    /**
     * 对消息进行签名（DIGEST模式）
     * 流程：消息 -> SHA256哈希 -> KMS签名哈希值
     * 
     * @param message 原始消息
     * @return Base64编码的签名
     */
    public String signMessage(String message) {
        return signMessage(message, MessageType.DIGEST, SigningAlgorithmSpec.RSASSA_PSS_SHA_256);
    }
    
    /**
     * 对消息进行签名
     * 
     * @param message 消息内容
     * @param messageType 消息类型（RAW需要预哈希，DIGEST已经是哈希值）
     * @param algorithm 签名算法
     * @return Base64编码的签名
     */
    public String signMessage(String message, MessageType messageType, SigningAlgorithmSpec algorithm) {
        SigningResult result = signMessageWithLatency(message, messageType, algorithm);
        return result.getSignature();
    }
    
    /**
     * 对消息进行签名并返回延迟信息
     * 
     * @param message 消息内容
     * @param messageType 消息类型（RAW需要预哈希，DIGEST已经是哈希值）
     * @param algorithm 签名算法
     * @return 包含签名和延迟的结果对象
     */
    public SigningResult signMessageWithLatency(String message, MessageType messageType, SigningAlgorithmSpec algorithm) {
        try {
            // 只支持DIGEST模式：我们先手动哈希消息，然后传递哈希值给KMS
            String hashAlgo = getHashAlgorithmForSigningAlgorithm(algorithm);
            byte[] dataToSign = hashMessage(message.getBytes(StandardCharsets.UTF_8), hashAlgo);
            logger.info("DIGEST mode: message hashed with {}, hash length: {} bytes", hashAlgo, dataToSign.length);
            
            // KMS签名（带延迟测量）
            KmsSigningResult kmsResult = signWithKmsWithLatency(dataToSign, algorithm, messageType);
            
            // 返回Base64编码的签名
            String encodedSignature = Base64.encodeBase64String(kmsResult.signature);
            logger.info("Message signed successfully with {}, KMS latency: {}ms", algorithm, kmsResult.latencyMs);
            
            return new SigningResult(encodedSignature, kmsResult.latencyMs);
            
        } catch (Exception e) {
            logger.error("Error signing message", e);
            throw new RuntimeException("Failed to sign message", e);
        }
    }
    
    
    
    
    /**
     * 使用指定算法哈希消息
     */
    private byte[] hashMessage(byte[] message, String algorithm) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance(algorithm);
        return digest.digest(message);
    }
    
    /**
     * 获取签名算法对应的哈希算法
     */
    private String getHashAlgorithmForSigningAlgorithm(SigningAlgorithmSpec algorithm) {
        String algoStr = algorithm.toString();
        if (algoStr.contains("SHA_256") || algoStr.contains("SHA256")) {
            return "SHA-256";
        } else if (algoStr.contains("SHA_384") || algoStr.contains("SHA384")) {
            return "SHA-384";
        } else if (algoStr.contains("SHA_512") || algoStr.contains("SHA512")) {
            return "SHA-512";
        }
        return "SHA-256"; // 默认
    }
    
    /**
     * 使用KMS进行签名
     * KMS会自动处理PSS填充（当使用RSASSA_PSS算法时）
     */
    private byte[] signWithKms(byte[] data, SigningAlgorithmSpec algorithm, MessageType messageType) {
        KmsSigningResult result = signWithKmsWithLatency(data, algorithm, messageType);
        return result.signature;
    }
    
    /**
     * 使用KMS进行签名并测量延迟
     * KMS会自动处理PSS填充（当使用RSASSA_PSS算法时）
     */
    private KmsSigningResult signWithKmsWithLatency(byte[] data, SigningAlgorithmSpec algorithm, MessageType messageType) {
        long startTime = System.currentTimeMillis();
        
        SignRequest signRequest = SignRequest.builder()
                .keyId(keyId)
                .message(SdkBytes.fromByteArray(data))
                .signingAlgorithm(algorithm)
                .messageType(messageType)  // 根据实际消息类型设置
                .build();
        
        SignResponse signResponse = kmsClient.sign(signRequest);
        
        long endTime = System.currentTimeMillis();
        long kmsLatency = endTime - startTime;
        
        logger.info("KMS signing completed with algorithm: {}, messageType: {}, latency: {}ms", 
                    algorithm, messageType, kmsLatency);
        
        return new KmsSigningResult(signResponse.signature().asByteArray(), kmsLatency);
    }
    
    
    
    
    
    public void close() {
        if (kmsClient != null) {
            kmsClient.close();
        }
    }
}