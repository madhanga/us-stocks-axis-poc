# US Stocks Axis POC

This project is a Go-based Proof of Concept (POC) utility designed to facilitate secure communication with the Axis Bank API, specifically for US Stocks related operations. It handles JSON Web Encryption (JWE) and JSON Web Signature (JWS) for securing request payloads and decrypting responses, along with generating checksums for data integrity.

## Features

*   **JWE/JWS Encryption:** Encrypts JSON payloads using RSA public keys and signs them with RSA private keys, adhering to JWE and JWS standards.
*   **JWE/JWS Decryption:** Decrypts and verifies signed and encrypted responses.
*   **Checksum Generation:** Computes a checksum for JSON payloads using HMAC SHA256 with a derived key (PBKDF2).
*   **cURL Command Generation:** For encryption operations, it generates a ready-to-use `cURL` command, including necessary headers and the encrypted payload, and copies it to the clipboard (macOS only).
*   **Flexible Modes:** Supports both encryption of local JSON files and decryption of provided encrypted strings.

## Prerequisites

Before running this application, ensure you have the following installed:

*   **Go (1.24.0 or higher):** The project is built with Go.
*   **pbcopy (macOS only):** The encryption mode uses `pbcopy` to put the generated cURL command into the clipboard. If you are on a different OS, you will need to manually copy the output.

## Setup

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/madhanga/us-stocks-axis-poc.git
    cd us-stocks-axis-poc
    ```

2.  **Install Go modules:**
    ```bash
    go mod tidy
    ```

3.  **Place Certificates:**
    Ensure your RSA public and private key files are located in the `certs/` directory. The application expects:
    *   `certs/angel_one_cert_public.crt`: Axis Bank's public certificate.
    *   `certs/wildcard_angelone_in_private_key.key`: Your client's private key.

4.  **Place JSON Payload Files:**
    Place your raw JSON request payload files (e.g., `check-rate.json`, `customer-validate.json`) into the `json/` directory.

## Usage

The utility operates in two main modes: encryption (`-enc`) and decryption (`-dec`). You must choose one mode per execution.

### Encryption Mode

To encrypt a JSON payload and generate a cURL command:
Note
 - the JSON file name should match the path of the API endpoint
    eg. if end point to be invoked in cURL is https://sakshamuat.axisbank.co.in/gateway/api/argo/v1/native/customer-validate, then the json should be json/customer-validate.json
    
 - the cURL command will be copied to clipboard


```bash
go run main.go -enc json/<your-json-file>.json
```

**Example:**
```bash
go run main.go -enc json/check-rate.json
```
This will read `json/check-rate.json`, encrypt it, sign it, and then print a `cURL` command to the console and copy it to your clipboard (on macOS).

### Decryption Mode

To decrypt an encrypted string:

```bash
go run main.go -dec "<your-encrypted-string>"
```

**Example:**
```bash
go run main.go -dec "eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIn0...."
```
This will decrypt the provided string and print the original payload to the console.

## Project Structure

*   `main.go`: The main application logic, handling encryption, decryption, checksum generation, and command-line argument parsing.
*   `certs/`: Contains the RSA public and private key files required for cryptographic operations.
*   `json/`: Contains example or actual JSON payload files used for encryption.
*   `go.mod`, `go.sum`: Go module dependency files.

## Dependencies

This project uses the following Go libraries:

*   `github.com/lestrrat-go/jwx/v2`: For JWE, JWS, and JWK operations.
*   `golang.org/x/crypto/pbkdf2`: For key derivation in checksum generation.
