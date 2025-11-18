#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>

void *receive_messages(void *socket_desc) {
    int sock = *(int*)socket_desc;
    char buffer[1024];
    int read_size;
    
    while((read_size = recv(sock, buffer, sizeof(buffer), 0)) > 0) {
        buffer[read_size] = '\0';
        printf("Received: %s", buffer);
    }
    
    return NULL;
}

int main() {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in server;
    char message[1024];
    pthread_t receive_thread;
    
    server.sin_addr.s_addr = inet_addr("192.168.235.63");
    server.sin_family = AF_INET;
    server.sin_port = htons(80);
    
    if (connect(sock, (struct sockaddr *)&server, sizeof(server)) < 0) {
        printf("Connection failed\n");
        return 1;
    }
    
    printf("Connection successful\n");
    
    // 创建接收消息的线程
    if(pthread_create(&receive_thread, NULL, receive_messages, (void*)&sock) < 0) {
        printf("Could not create receive thread\n");
        return 1;
    }
    
    // 主线程负责发送消息
    while(1) {
        printf("Enter message (type 'exit' to quit): ");
        fgets(message, sizeof(message), stdin);
        
        if(strncmp(message, "exit", 4) == 0) {
            break;
        }
        
        if(send(sock, message, strlen(message), 0) < 0) {
            printf("Send failed\n");
            break;
        }
    }
    
    // 关闭socket
    close(sock);
    return 0;
}