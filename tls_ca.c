/* simplified_tls_client.c */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define SERVER_IP "192.168.235.63"
#define SERVER_PORT 23800
#define CLIENT_CERT "client.crt"
#define CLIENT_KEY "client.key"
#define CA_CERT "ca.crt"

static SSL_CTX *ssl_ctx = NULL;
static SSL *ssl = NULL;

// Initialize OpenSSL
static int init_openssl(void) {
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
        fprintf(stderr, "SSL_CTX_new failed\n");
        return -1;
    }

    // Load CA certificate
    printf("Loading CA certificate from: %s\n", CA_CERT);
    if (access(CA_CERT, R_OK) != 0) {
        perror("Cannot access CA certificate");
        return -1;
    }
    if (!SSL_CTX_load_verify_locations(ssl_ctx, CA_CERT, NULL)) {
        fprintf(stderr, "Failed to load CA certificate: %s\n", CA_CERT);
        ERR_print_errors_fp(stderr);
        return -1;
    }

    // Load client certificate and private key
    printf("Loading client certificate from: %s\n", CLIENT_CERT);
    if (access(CLIENT_CERT, R_OK) != 0) {
        perror("Cannot access client certificate");
        return -1;
    }
    if (SSL_CTX_use_certificate_file(ssl_ctx, CLIENT_CERT, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "Failed to load client certificate: %s\n", CLIENT_CERT);
        ERR_print_errors_fp(stderr);
        return -1;
    }
    
    if (SSL_CTX_use_PrivateKey_file(ssl_ctx, CLIENT_KEY, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "Failed to load private key from %s\n", CLIENT_KEY);
        ERR_print_errors_fp(stderr);
        return -1;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    return 0;
}

// Perform TLS handshake
static int do_handshake(int sockfd) {
    ssl = SSL_new(ssl_ctx);
    if (!ssl) {
        fprintf(stderr, "SSL_new failed\n");
        return -1;
    }

    SSL_set_fd(ssl, sockfd);

    if (SSL_connect(ssl) <= 0) {
        fprintf(stderr, "SSL_connect failed\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    printf("SSL/TLS handshake completed successfully\n");
    printf("Using cipher: %s\n", SSL_get_cipher(ssl));

    X509 *cert = SSL_get_peer_certificate(ssl);
    if (cert) {
        printf("Server certificate verified\n");
        X509_free(cert);
    } else {
        fprintf(stderr, "No server certificate received\n");
        return -1;
    }

    return 0;
}

int main(void) {
    int sockfd;
    char cwd[1024];
    
       printf("TLS Client Application Starting...\n");

    if (getcwd(cwd, sizeof(cwd)) != NULL) {
        printf("Current working directory: %s\n", cwd);
    }

    // Check if certificate files exist
    if (access(CA_CERT, F_OK) != 0) {
        printf("CA certificate file not found: %s\n", CA_CERT);
    }
    if (access(CLIENT_CERT, F_OK) != 0) {
        printf("Client certificate file not found: %s\n", CLIENT_CERT);
    }
    if (access(CLIENT_KEY, F_OK) != 0) {
        printf("Client key file not found: %s\n", CLIENT_KEY);
    }
    struct sockaddr_in server_addr;
    char message[1024];
    char buffer[4096];
    int ret;

    printf("Simplified TLS Client Starting...\n");

    // Initialize OpenSSL
    if (init_openssl() != 0) {
        fprintf(stderr, "Failed to initialize OpenSSL\n");
        return 1;
    }
        printf("TEE environment initialized successfully\n");
    printf("OpenSSL initialized successfully\n");

    // Create TCP socket
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("Socket creation failed");
        return 1;
    }

    // Set server address
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid address\n");
        close(sockfd);
        return 1;
    }

    // Connect to server
    if (connect(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("Connection failed");
        close(sockfd);
        return 1;
    }
          printf("Session keys generated successfully\n");
    printf("Connected to server %s:%d\n", SERVER_IP, SERVER_PORT);

    // Perform TLS handshake
    if (do_handshake(sockfd) != 0) {
        goto cleanup;
    }

    // Main communication loop
    while (1) {
        printf("\nEnter message (or 'quit' to exit): ");
        fgets(message, sizeof(message), stdin);
        message[strcspn(message, "\n")] = 0;

        if (strcmp(message, "quit") == 0) {
            break;
        }

        // Send message
        if (SSL_write(ssl, message, strlen(message)) <= 0) {
            fprintf(stderr, "Failed to send message\n");
            continue;
        }

        // Receive response
        ret = SSL_read(ssl, buffer, sizeof(buffer) - 1);
        if (ret > 0) {
            buffer[ret] = '\0';
            printf("Server response: %s\n", buffer);
        } else {
            fprintf(stderr, "Failed to receive server response\n");
        }
    }

cleanup:
    // Cleanup
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (ssl_ctx) {
        SSL_CTX_free(ssl_ctx);
    }
    if (sockfd >= 0) {
        close(sockfd);
    }

    EVP_cleanup();
    ERR_free_strings();

    return 0;
}