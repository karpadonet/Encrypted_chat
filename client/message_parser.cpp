#include "message_parser.h"
#include "helper_funcs.h"

//make the header
//function creates a payload header
std::vector<unsigned char> make_header(unsigned char * uuid,
                             int version,
                             int code,
                             int payloadSize)
{
    std::vector<unsigned char> header;

    for (int i = 0; i < UUID_SIZE; i++) {
        header.push_back(uuid[i]);
    }

    // version (1 byte)
    header.push_back((unsigned char)version);

    //code (2 bytes)
    std::vector<unsigned char> code_bytes = convert_le(code, 2);
    for (char c : code_bytes)
        header.push_back(c);

    //payload size (4 bytes)
    std::vector<unsigned char> size_bytes = convert_le(payloadSize, 4);
    for (char c : size_bytes)
        header.push_back(c);

    return header;
}


//function creates the payload for a registartion message
std::vector<unsigned char> reg_payload(const std::string name,
                                         const char * pub_key){

    std::vector<unsigned char> payload;

    // copy the user name
    for (int i=0; i < name.size(); i++)
    {
        unsigned char c = name[i];
        payload.push_back(name[i]);
    }

    //pad last char with termination
    payload.push_back('\0');

    // pad the rest of the 255 bytes with zeros
    for( int i = 0; i < UNAME_SIZE - (name.size() + 1); i++)
    {
        payload.push_back(0);
    }

    //copy 160 bytes of the public key
    for (int i = 0; i < KEY_SIZE; i++) {
        payload.push_back(pub_key[i]);
    }
 
    return payload;

}


//function creates the payload for a public key request
std::vector<unsigned char> pub_key_req_payload(unsigned char * other_uuid){

    std::vector<unsigned char> payload;

    for (int i = 0; i < 16; i++)
        payload.push_back(other_uuid[i]);

    return payload;

}

//function creates the payload for a symmetric key request message
std::vector<unsigned char> sym_key_req_payload(unsigned char * other_uuid) {

    std::vector<unsigned char> payload;

    //destination uuid
    for (int i = 0; i < 16; i++)
        payload.push_back(other_uuid[i]);

    //message type
    payload.push_back(static_cast<unsigned char>(MessageType::SYM_KEY_REQ));

    //message content size = 0
    for (int i = 0; i < 4 ; i++)
        payload.push_back(0);

        return payload;
};


//function generates the payload for a symmetric key send message
std::vector<unsigned char> sym_key_payload(unsigned char * other_uuid, std::string enc_sym_key) {

    std::vector<unsigned char> payload;

    //destination uuid
    for (int i = 0; i < 16; i++)
        payload.push_back(other_uuid[i]);

    //message type
    payload.push_back(static_cast<unsigned char>(MessageType::SYM_KEY_SEND));

    //message content size  = 128
    std::vector<unsigned char> size_bytes = convert_le(128, 4);
    for (unsigned char c: size_bytes)
        payload.push_back(c);

    //symmetric key
    for (int i = 0; i < 128; i++)
        payload.push_back(enc_sym_key.at(i));

    return payload;
}


//function generates the payload for a text message payload
std::vector<unsigned char> text_msg_payload(unsigned char * other_uuid, unsigned int size, unsigned char * text) {

    std::vector<unsigned char> payload;

    //destination uuid
    for (int i = 0; i < 16; i++)
        payload.push_back(other_uuid[i]);

    //message type
    payload.push_back(static_cast<unsigned char>(MessageType::TXT_MSG_SEND));


    //message content size = test size given by param size
    std::vector<unsigned char> size_bytes = convert_le(size, 4);
    for (unsigned char c: size_bytes)
        payload.push_back(c);

    // text content
    for (int i = 0; i < size; i++)
        payload.push_back(text[i]);

    return payload;

}


//function parses the payload for a public key response from the server - TODO
void  parse_public_key_msg(std::vector<unsigned char> payload, std::string & uuid, char * pub_key){

    // copy data from the vector into a string
    uuid = char_vec_to_hex(payload, 16); 

    // copy data from the vector into a public key buffer of length 160
    for (int i = 16; i< payload.size(); i++)
    {
        pub_key[i -16] = payload[i];
    }

}


//function removes a message from a sequence of messages received from the server and returns its content
std::vector<unsigned char> parse_data_msg(std::vector<unsigned char>& data_msg, MessageType & type, std::string & src_uuid) {

    std::vector<unsigned char> data;

    if (data_msg.size() < 21)
    {
        type = MessageType::NONE;
        return data;
    }


    //copy user id from the vector - first 16 bytes
    src_uuid = char_vec_to_hex(data_msg, 16); 

    //message id
    int msg_id = data_msg[16] | (data_msg[17] << 8) | (data_msg[18] << 16) | (data_msg[19] << 24);

    //message type
    type = static_cast<MessageType>(data_msg[20]);

    //get content size for this message - handle little endian
    unsigned int cont_size = 0;
    cont_size = data_msg[21] | (data_msg[22] << 8) | (data_msg[23] << 16) | (data_msg[24] << 24);

    //copy actual data
    for (int i = 0; i < cont_size ; i++)
        data.push_back(data_msg[i+25]);

    //remove already read data from data msg
    // size to be removed 25 + cont_size
    data_msg.erase(data_msg.begin(), data_msg.begin() + 25 + cont_size);

    return data;
}


