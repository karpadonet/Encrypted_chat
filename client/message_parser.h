#ifndef M_PARSER
#define M_PARSER

#define UNAME_SIZE 255
#define KEY_SIZE 160
#define UUID_SIZE 16

#define SERVER_HEADER_SIZE 7


enum class ClientMessageCodes {
    REGISTER = 600,
    USER_LIST_REQ = 601,
    PUBLIC_KEY_REQ = 602,
    SEND_MSG_REQ = 603,
    PENDING_MSG_REQ = 604
};


enum class ServerMessageCodes {
    REGISTER_ACK = 2100,
    USER_LIST = 2101,
    PUBLIC_KEY = 2102,
    MSG_SENT = 2103,
    MSG_LIST = 2104,
    MSG_ERR = 9000
};

enum class MessageType {
    SYM_KEY_REQ = 1,
    SYM_KEY_SEND = 2,
    TXT_MSG_SEND = 3,
    FILE_SEND = 4,
    NONE = 5
};


#include <vector>
#include <string>

//function creates a payload header
std::vector<unsigned char> make_header(unsigned char * uuid,
                             int version,
                             int code,
                             int payloadSize);



//function creates the payload for a registartion message
std::vector<unsigned char> reg_payload(const std::string name,
                                         const char * pub_key);


//function creates the payload for a public key request
std::vector<unsigned char> pub_key_req_payload(unsigned char * other_uuid);

//function creates the payload for a symmetric key request message
std::vector<unsigned char> sym_key_req_payload(unsigned char * other_uuid);


//function generates the payload for a symmetric key send message
std::vector<unsigned char> sym_key_payload(unsigned char * other_uuid, std::string enc_sym_key);

//function generates the payload for a text message payload
std::vector<unsigned char> text_msg_payload(unsigned char * other_uuid, unsigned int size, unsigned char * text);

//function removes a messafe from a sequence of messages received from the server and returns its content
std::vector<unsigned char> parse_data_msg(std::vector<unsigned char>& data_msg, MessageType & type, std::string & src_uuid);

//function parses the payload for a public key response from the server
void  parse_public_key_msg(std::vector<unsigned char> payload, std::string & uuid, char * pub_key);


#endif