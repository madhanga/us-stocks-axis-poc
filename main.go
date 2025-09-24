package main

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwe"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"

	"golang.org/x/crypto/pbkdf2"
)

func main() {
	// Define flags
	encFile := flag.String("enc", "", "JSON filename located in the json/ folder (e.g. request.json)")
	decStr := flag.String("dec", "", "Decrypted string to process")

	flag.Parse()

	axisPubKey, err := getRSAPublicKey("certs/angel_one_cert_public.crt")
	if err != nil {
		fmt.Printf("Error loading Axis public key: %v\n", err)
		os.Exit(1)
	}

	aoPrivarteKey, err := getRSAPrivateKey("certs/wildcard_angelone_in_private_key.key")
	if err != nil {
		fmt.Printf("Error loading client private key: %v\n", err)
		os.Exit(1)
	}

	// Ensure only one mode is selected
	if (*encFile == "" && *decStr == "") || (*encFile != "" && *decStr != "") {
		fmt.Println("Usage:")
		fmt.Println(`  -enc <filename>   
provide a JSON filename in json/ folder. JSON file name should match the path of the API endpoint. eg. if end point to be invoked in cURL is https://sakshamuat.axisbank.co.in/gateway/api/argo/v1/native/customer-validate, then the json should be json/customer-validate.json`)

		fmt.Println()
		fmt.Println("  -dec <string> provide decrypted string")
		os.Exit(1)
	}

	if *encFile != "" {
		path := *encFile
		fmt.Println("Mode: enc")
		fmt.Println("JSON file path:", path)

		encrypt(path, axisPubKey, aoPrivarteKey)
	}

	if *decStr != "" {
		fmt.Println("Mode: dec")
		decrypt(*decStr, axisPubKey, aoPrivarteKey)
		return
	}
}

func encrypt(filePath string, axisPubKey *rsa.PublicKey, aoPrivarteKey *rsa.PrivateKey) {
	partnerId := "NATANGELONE001"
	data, err := os.ReadFile(filePath)
	if err != nil {
		fmt.Printf("Error in reading file %s: %v", filePath, err)
		os.Exit(1)
	}
	payload, err := createPayloadWithCheckSum(data, partnerId)
	if err != nil {
		fmt.Printf("Error creating payload with checksum: %v", err)
		os.Exit(1)
	}

	encrypted, err := jweEncryptAndSign(axisPubKey, aoPrivarteKey, payload)
	if err != nil {
		fmt.Printf("Error encrypting: %v\n", err)
		os.Exit(1)
	}

	base := filepath.Base(filePath)
	name := strings.TrimSuffix(base, filepath.Ext(base))

	text := fmt.Sprintf(`curl --tlsv1.2 \
            	--cert-type P12 --cert us-funds-uat.angelone.in.p12:angelaxis@123 \
              -H "Content-Type: text/plain" \
              -H "x-fapi-channel-id: ANGELONE_ARGO" \
              -H "x-fapi-epoch-millis: 1757056988835" \
              -H "x-fapi-uuid: g2s1m323cdsi92nf2" \
              -H "x-fapi-serviceId: openapi" \
              -H "x-fapi-serviceVersion: 1.0" \
              -H "x-ibm-client-id: 72b515746007a52252ac03ee393cead0" \
              -H "x-ibm-client-secret: 8a83b6b39de1e2a32c36aaec9994cd64" \
              --data '%s' https://sakshamuat.axisbank.co.in/gateway/api/argo/v1/native/%s`, encrypted, name)
	cmd := exec.Command("pbcopy")
	in, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		panic(err)
	}

	_, _ = in.Write([]byte(text))
	in.Close()
	cmd.Wait()

	fmt.Println("cURL copied to clipboard.")
}

func createPayloadWithCheckSum(data []byte, partnerId string) (string, error) {
	checkSum, err := createChecksum(string(data), partnerId)
	if err != nil {
		return "", fmt.Errorf("Error creating checksum: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return "", fmt.Errorf("error parsing JSON: %v", err)
	}

	// Since we know only one key exists, get it
	var firstKey string
	var firstVal any
	for k, v := range raw {
		firstKey = k
		firstVal = v
		break
	}

	// Convert value to a map and insert checksum
	if m, ok := firstVal.(map[string]any); ok {
		m["checksum"] = checkSum
		raw[firstKey] = m
	}

	payloadRaw := map[string]any{
		"Data": raw,
		"Risk": map[string]any{},
	}

	payload, err := json.Marshal(payloadRaw)
	if err != nil {
		return "", fmt.Errorf("error in marshalling back json: %v", err)
	}

	return string(payload), nil
}

func decrypt(encrypted string, axisPubKey *rsa.PublicKey, aoPrivarteKey *rsa.PrivateKey) {
	decrypted, err := jweVerifyAndDecrypt(axisPubKey, aoPrivarteKey, encrypted)
	if err != nil {
		fmt.Printf("Error decrypting/verifying: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Decrypted = %s\n", decrypted)

}

// /// Encrypt
func jweEncryptAndSign(publicKey *rsa.PublicKey, privateKey *rsa.PrivateKey, payload string) (string, error) {
	encrypted, err := jweEncrypt(publicKey, payload)
	if err != nil {
		return "", err
	}
	return jwSign(privateKey, encrypted)
}

func jweEncrypt(publicKey *rsa.PublicKey, payload string) (string, error) {
	// Create JWK from RSA public key
	jwkKey, err := jwk.FromRaw(publicKey)
	if err != nil {
		return "", fmt.Errorf("failed to create JWK from public key: %v", err)
	}

	// Encrypt the payload
	encrypted, err := jwe.Encrypt(
		[]byte(payload),
		jwe.WithKey(jwa.RSA_OAEP_256, jwkKey),
		jwe.WithContentEncryption(jwa.A256GCM),
	)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt payload: %v", err)
	}

	return string(encrypted), nil
}

func jwSign(privateKey *rsa.PrivateKey, payloadToSign string) (string, error) {
	// Create JWK from RSA private key
	jwkKey, err := jwk.FromRaw(privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to create JWK from private key: %v", err)
	}

	// Create JWS header
	headers := jws.NewHeaders()
	if err := headers.Set(jws.AlgorithmKey, jwa.RS256); err != nil {
		return "", fmt.Errorf("failed to set algorithm header: %v", err)
	}

	// Sign the payload
	signed, err := jws.Sign([]byte(payloadToSign), jws.WithKey(jwa.RS256, jwkKey, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", fmt.Errorf("failed to sign payload: %v", err)
	}

	return string(signed), nil
}

//// Decrypt

func jweVerifyAndDecrypt(publicKey *rsa.PublicKey, privateKey *rsa.PrivateKey, payloadToBeDecrypted string) (string, error) {
	isSignatureVerified, verifyPayload, err := jwSignatureVerify(publicKey, payloadToBeDecrypted)
	if err != nil {
		return "", err
	}

	if !isSignatureVerified {
		return "", err
	}

	return jweDecrypt(privateKey, verifyPayload)
}

func jwSignatureVerify(publicKey *rsa.PublicKey, signedPayloadToVerify string) (bool, string, error) {
	jwkKey, err := jwk.FromRaw(publicKey)
	if err != nil {
		return false, "", fmt.Errorf("failed to create JWK from public key: %v", err)
	}

	// Verify the signature
	verifiedPayload, err := jws.Verify([]byte(signedPayloadToVerify), jws.WithKey(jwa.RS256, jwkKey))
	isSignatureValid := err == nil
	payload := ""

	if isSignatureValid {
		payload = string(verifiedPayload)
	}

	return isSignatureValid, payload, nil
}

func jweDecrypt(privateKey *rsa.PrivateKey, jweEncryptedPayload string) (string, error) {
	jwkKey, err := jwk.FromRaw(privateKey)
	if err != nil {
		return "", err
	}
	encrypted, err := jwe.Decrypt(
		[]byte(jweEncryptedPayload),
		jwe.WithKey(jwa.RSA_OAEP_256, jwkKey),
	)
	return string(encrypted), err
}

func getRSAPublicKey(filename string) (*rsa.PublicKey, error) {
	certPEM, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read public certificate file: %w", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("failed to decode PEM block containing certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	rsaPubKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key in certificate is not of type RSA")
	}

	return rsaPubKey, nil
}

func getRSAPrivateKey(filename string) (*rsa.PrivateKey, error) {
	keyPEM, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key file: %w", err)
	}

	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("failed to decode PEM block containing private key")
	}

	privKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Try PKCS#1 private key
		privKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key (PKCS8 or PKCS1): %w", err)
		}
	}

	rsaPrivKey, ok := privKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not of type RSA")
	}

	return rsaPrivKey, nil
}

// create check sum
// createChecksum creates a checksum based on JSON payload and partner ID
func createChecksum(jsonPayload, partnerID string) (string, error) {
	sortedJSON, err := sortJsonByKeys(jsonPayload)
	if err != nil {
		return "", fmt.Errorf("failed to sort JSON for checksum: %w", err)
	}

	derivedKey, err := getDerivedKey(partnerID)
	if err != nil {
		return "", fmt.Errorf("failed to derive key for checksum: %w", err)
	}

	checksum, err := generateHmac256(sortedJSON, derivedKey)
	if err != nil {
		return "", fmt.Errorf("failed to generate HMAC for checksum: %w", err)
	}

	return checksum, nil
}

func sortJsonByKeys(jsonString string) (string, error) {
	var data interface{}
	err := json.Unmarshal([]byte(jsonString), &data)
	if err != nil {
		return "", fmt.Errorf("failed to unmarshal JSON: %w", err)
	}

	sortedData := sortRecursively(data)

	sortedJSONBytes, err := json.Marshal(sortedData)
	if err != nil {
		return "", fmt.Errorf("failed to marshal sorted JSON: %w", err)
	}

	return string(sortedJSONBytes), nil
}

func sortRecursively(node interface{}) interface{} {
	switch n := node.(type) {
	case map[string]interface{}:
		sortedMap := make(map[string]interface{})
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			sortedMap[k] = sortRecursively(n[k])
		}
		return sortedMap
	case []interface{}:
		sortedSlice := make([]interface{}, len(n))
		for i, v := range n {
			sortedSlice[i] = sortRecursively(v)
		}
		return sortedSlice
	default:
		return node
	}
}

// generateHmac256 generates an HMAC SHA256 hash
func generateHmac256(message, key string) (string, error) {
	h := hmac.New(sha256.New, []byte(key))
	_, err := h.Write([]byte(message))
	if err != nil {
		return "", fmt.Errorf("failed to write message to HMAC: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// getDerivedKey derives a key using PBKDF2
func getDerivedKey(key string) (string, error) {
	salt := "native"
	iterations := 50
	keyLen := 32 // 256 bits / 8 bits/byte = 32 bytes

	derivedKey := pbkdf2.Key([]byte(key), []byte(salt), iterations, keyLen, sha256.New)
	return hex.EncodeToString(derivedKey), nil
}
