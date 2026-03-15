#include <boost/asio.hpp>
#include <iostream>
#include <fstream>
#include <string>
#include <cctype>
#include <stdexcept>
#include <utility>
#include "helper_funcs.h"
#include "message_parser.h"
#include "ClientList.h"

using boost::asio::ip::tcp;

#include "RSAWrapper.h"
#include "AESWrapper.h"
#include "Base64Wrapper.h"


/*********************************************************
 * 
 *  Data send and receive functions
 * 
 *********************************************************/


//send data to the server
void send_request(tcp::socket& s,
                  const std::vector<unsigned char>& header,
                  const std::vector<unsigned char>& payload)
{
    std::vector<unsigned char> request(header.size() + payload.size());
    std::copy_n(header.data(),  header.size(),  request.data());
    std::copy_n(payload.data(), payload.size(), request.data() + header.size());

    boost::asio::write(s, boost::asio::buffer(request));
}


struct ServerResponse {
    unsigned int version;
    unsigned short code;
    unsigned long payload_size;
    std::vector<unsigned char> payload;
};

//receive data from server
ServerResponse recieve_answer(tcp::socket& s) {

    ServerResponse res_data;

    // read the header data
    std::vector<unsigned char> header(SERVER_HEADER_SIZE);
    boost::asio::read(s, boost::asio::buffer(header));

    res_data.version = header[0]; 
    if (header[0]!= 1 && header[0]!=2)
        throw std::invalid_argument("Received a bad version number");
    

    // check the validity of the params
    res_data.code = header[1] | header[2] << 8;
    if (static_cast<ServerMessageCodes>(res_data.code) != ServerMessageCodes::REGISTER_ACK &&
        static_cast<ServerMessageCodes>(res_data.code) != ServerMessageCodes::USER_LIST &&
        static_cast<ServerMessageCodes>(res_data.code) != ServerMessageCodes::PUBLIC_KEY &&
        static_cast<ServerMessageCodes>(res_data.code) != ServerMessageCodes::MSG_SENT &&
        static_cast<ServerMessageCodes>(res_data.code) != ServerMessageCodes::MSG_LIST &&
        static_cast<ServerMessageCodes>(res_data.code) != ServerMessageCodes::MSG_ERR)
        {
            throw std::invalid_argument("Received a bad message code");
        }   

    res_data.payload_size = header[3] | (header[4] << 8) | (header[5] << 16) | (header[6] << 24);
    
    if (res_data.payload_size != 0)
    {
        std::vector<unsigned char> payload(res_data.payload_size);
        boost::asio::read(s, boost::asio::buffer(payload)); 
        res_data.payload = payload;

        if (res_data.payload_size != res_data.payload.size())  //check how many bytes were recieved!!!
            throw std::invalid_argument("Received corrupter payload or payload size field!");
    }
    
    return res_data;
}


/*********************************************************
 * 
 * user input handling function
 * 
 * 
 *********************************************************/

static void print_menu() {
    std::cout <<
        "MessageU client at your service.\n\n"
        "110) Register\n"
        "120) Request for clients list\n"
        "130) Request for public key\n"
        "140) Request for waiting messages\n"
        "150) Send a text message\n"
        "151) Send a request for symmetric key\n"
        "152) Send your symmetric key\n"
        "  0) Exit client\n"
        "? ";
}

static int read_menu_choice() {
    std::string line;
    if (!std::getline(std::cin, line))
         throw std::runtime_error("EOF or read failure");
    line = trim(line);
    if (!is_digit(line))
    {
        std::cout << "Menu choice must be digits only" << std::endl;
        return -1;
    }
    return std::stoi(line);
}

enum class Menu {
    Exit = 0,
    Register = 110,
    ClientsList = 120,
    PublicKey = 130,
    WaitingMessages = 140,
    SendText = 150,
    SendSymKeyReq = 151,
    SendSymKey = 152
};

// -------- main --------------------------------------------------------------

int main() {
    try {
        // read files (must exist)
        std::ifstream server_file("server.info", std::ios::binary);
        if (!server_file) throw std::runtime_error("server.info not found");

        std::string line;
        std::getline(server_file, line);
        std::string ip_adrs;
        std::string port;
        std::size_t pos = line.find(':');
        ip_adrs = trim(line.substr(0, pos));
        if (!is_ip_add(ip_adrs)) {
            throw std::invalid_argument("bad ip address format");
        }
        port = trim(line.substr(pos +1, line.length()));

        if (!is_digit(port)) {
            throw std::invalid_argument("the port is not numeric");
        }

        // try to read user info from a file
        bool first_reg = true;
       
        std::ifstream info_file("my.info", std::ios_base::binary);
        std::string name, uuid, key_b64;
        std::string priv_key;
        char pub_key[160] = {0};
        ClientList client_list;

        if (info_file)
        {
            // user alreads exists
            first_reg = false;

            //check param validity
            std::getline(info_file, name);  // read username
            std::getline(info_file, uuid);  // read user id

            // read private key
            std::string line;
            std::getline(info_file, line);
            key_b64 = trim(line);
            while(line != "")
            {
                std::getline(info_file, line);
                key_b64 = key_b64 + "\n" + trim(line);
            }
           

            //trim
            name = trim(name);
            uuid = trim(uuid);
            key_b64 = trim(key_b64);

            // check validity of read params
            if (!is_valid_username(name))
                throw std::invalid_argument("Bad user name!");

            // check uuid validity
            if(!is_valid_uuid(uuid))
                throw std::invalid_argument("Bad uuid format!");

            //check key validity
            if (!is_valid_key(key_b64))
                throw std::invalid_argument("Bad private key format!");

            // decode the private key
            priv_key = Base64Wrapper::decode(key_b64);

            // generate a public key
            RSAPrivateWrapper rsapriv(priv_key);
            rsapriv.getPublicKey(pub_key, 1024);


        }

        // connect
        boost::asio::io_context io;
        tcp::resolver resolver(io);
        tcp::socket  socket(io);
        auto endpoints = resolver.resolve(ip_adrs, port);
        boost::asio::connect(socket, endpoints);

        // === MENU LOOP ===
        for (;;) {
            print_menu();
            int choice = read_menu_choice();
            std::cout << choice << std::endl;

            switch (choice) {
                
                case static_cast<unsigned int>(Menu::Exit): {
                    std::cout << "Stopping client\n";
                    boost::system::error_code ec;
                    socket.shutdown(tcp::socket::shutdown_both, ec);
                    socket.close(ec);
                    exit(1);
                    break;
                }
                case static_cast<unsigned int>(Menu::Register): {

                    if (first_reg)  //if no my.info file exists
                    {
                        // register a new user - get username from the user
                        std::cout << "First registartion! Enter a new username:" << std::endl;
                        std::getline(std::cin, name);
                        name = trim(name);
                        if (!is_valid_username(name))
                        {
                            std::cout << "bad user name provided!";
                            continue;
                        }

                        // generate a private
                        RSAPrivateWrapper rsapriv;

                        // generate a private key
                        priv_key =  rsapriv.getPrivateKey();

                        // generate a public key now
                        rsapriv.getPublicKey(pub_key, 1024);

                        //generate and send a message
                        uuid = "0000000000000000";  //dummy uuid for initial registartion
                        unsigned char uuid_buff[16] = {0};
                        hex_to_char_buff(uuid, uuid_buff);

                        std::vector<unsigned char> header = make_header(uuid_buff, 1, static_cast<int>(ClientMessageCodes::REGISTER), 160 + 255);
                        std::vector<unsigned char> payload = reg_payload(name, pub_key);
                        try {
                            send_request(socket, header, payload);
                        } catch (const boost::system::system_error& e) {
                            std::cerr << "Registartion Send failed" << e.code() <<  e.what() << "\n";
                            continue;
                        }

                        ServerResponse server_data;
                        try {
                            server_data = recieve_answer(socket);
                        }
                        catch (const std::invalid_argument& e) {
                            std::cerr << "Invalid data received: " << e.what() << std::endl;
                            continue;
                        }

                        //check response status
                        if (static_cast<ServerMessageCodes>(server_data.code) != ServerMessageCodes::MSG_ERR)
                        {
                            // if successful - save the username, uuid and key in a new my.info file!
                            std::ofstream file("my.info");

                            if (!file.is_open())
                            {
                                std::cout << "could not open file for writing. Please re-register using code 110!" << std::endl;
                                continue;
                            }

                            file << name << std::endl;
                            uuid = char_vec_to_hex(server_data.payload, 16);  // convert binary data to hex string
                            file << uuid << std::endl;
                            key_b64 = Base64Wrapper::encode(priv_key);
                            file << key_b64 << std::endl;
                                
                            file.close();
                        }
                        else
                        {
                            std::cout << "Error message recieved from server. Could not registger user!" << std::endl;
                            continue;
                        }
                        first_reg = false;
                    } 
                    else
                    {
                        // user already exists
                        std::cout << "User already registered to the system!" << std::endl;
                        continue;
                    }

                    break;
                }
                case static_cast<unsigned int>(Menu::ClientsList):
                {
                    if (!first_reg)
                    {
                        //generate and send a message
                        unsigned char uuid_buff[16] = {0};
                        hex_to_char_buff(uuid, uuid_buff);
                        std::vector<unsigned char> header = make_header(uuid_buff, 1, static_cast<int>(ClientMessageCodes::USER_LIST_REQ), 0);
                        std::vector<unsigned char> payload; //empty payload for user list request
                        //send user request message
                        try {
                            send_request(socket, header, payload);
                        } catch (const boost::system::system_error& e) {
                            std::cerr << "User list request failed" << e.code() <<  e.what() << "\n";
                            continue;
                        }

                        // wait for response
                        ServerResponse server_data;
                        try {
                            server_data = recieve_answer(socket);
                        }
                        catch (const std::invalid_argument& e) {
                            std::cerr << "Invalid data received: " << e.what() << std::endl;
                            continue;
                        }

                        if (static_cast<ServerMessageCodes>(server_data.code) != ServerMessageCodes::MSG_ERR)
                        {
                            int num_of_users = server_data.payload_size / (16 + 255);

                            std::cout << "Printing user list frpm server: " << std::endl;
                            std::cout << "################################" << std::endl;
                            for (int i = 0; i < num_of_users; i++)
                            {
                                std::vector<unsigned char> cur_uuid = {server_data.payload.begin() + i*(255+16),server_data.payload.begin() + i*(255+16) + 16};
                                std::vector<unsigned char> cur_username = {server_data.payload.begin() + i*(255+16) + 16 ,server_data.payload.begin() + i*(255+16) + 16 + 255};

                                std::cout << "user data for user number " << i << std::endl;
                                std::cout << "user id :" << char_vec_to_hex(cur_uuid, 16) << std::endl;
                                std::cout << "username: " << char_vec_to_str(cur_username, 255) << std::endl; 

                                //add a new user to the userlist
                                if (!client_list.is_user_in_list(char_vec_to_str(cur_username, 255)))
                                    client_list.addClient(char_vec_to_hex(cur_uuid, 16), char_vec_to_str(cur_username, 255));
                            }
                            
                        }
                        else
                        {
                            std::cout << "Error message recieved from server!" << std::endl;
                            continue;
                        }

                    }
                    else
                    {
                        std::cout << "Could not send user list request. Please register client first!" << std::endl;
                        continue;

                    }

                    break;
                }
                    
                case static_cast<unsigned int>(Menu::PublicKey): {

                    if (first_reg)
                    {
                        std::cout << "User not registered. Please register client first!" << std::endl;
                        continue;
                    }

                    //get a username from the user
                    std::cout << "Enter a username to pull his/hers public key from the server: " << std::endl;
                    std::string other_username;
                    std::getline(std::cin, other_username);

                    //check if it exists
                    if (client_list.is_user_in_list(other_username) )
                    {
                        // get user id for which we want to get the public key
                        std::string other_uuid = client_list.get_uuid(other_username);
                        
                        // generate a public key request message
                        unsigned char uuid_buff[16] = {0};
                        hex_to_char_buff(uuid, uuid_buff);
                        std::vector<unsigned char> header = make_header(uuid_buff, 1, static_cast<int>(ClientMessageCodes::PUBLIC_KEY_REQ), 16);
                        hex_to_char_buff(other_uuid, uuid_buff); 
                        std::vector<unsigned char> payload = pub_key_req_payload(uuid_buff);

                        //send the message
                        try {
                            send_request(socket, header, payload);
                        } catch (const boost::system::system_error& e) {
                            std::cerr << "Public key request message failed!" << e.code() <<  e.what() << "\n";
                            continue;
                        }

                        // wait for response
                        ServerResponse server_data;
                        try {
                            server_data = recieve_answer(socket);
                        }
                        catch (const std::invalid_argument& e) {
                            std::cerr << "Invalid data received: " << e.what() << std::endl;
                            continue;
                        }

                        // check server response validity
                        if (static_cast<ServerMessageCodes>(server_data.code) != ServerMessageCodes::MSG_ERR)
                        {
                            // parse the data
                            std::string reply_uuid;
                            char other_pub_key[160];
                            parse_public_key_msg(server_data.payload, reply_uuid, other_pub_key);
                            
                            // check we got the correct uuid back
                            if (reply_uuid == other_uuid)
                            {

                                client_list.set_pub_key(other_username, other_pub_key);

                            }
                            else
                            {
                                std::cout << "recieved wrong public key for a wrong uuid" << std::endl;
                                continue;

                            }

                        }
                        else
                        {
                            std::cout << "Error messahe recieved from server. Could not get user public key!" << std::endl;
                            continue;
                        }
                    }
                    else
                    {
                        std::cout << "User not found! Try updating the user list" << std::endl;
                        continue;
                    }

                    break;
                }
                case static_cast<unsigned int>(Menu::SendSymKeyReq):
                {
                    if (first_reg)
                    {
                        std::cout << "User not registered. Please register client first!" << std::endl;
                        continue;
                    }

                    //get a username from the user
                    std::cout << "Enter a username to request a symetric key from the user: " << std::endl;
                    std::string other_username;
                    std::getline(std::cin, other_username);

                     //check if it exists
                    if (!client_list.is_user_in_list(other_username) )
                    {
                        std::cout << "User not found! Try updating the user list" << std::endl;
                        continue;
                    }

                    //get other uuid (destination)
                    std::string other_uuid = client_list.get_uuid(other_username);

                    // generate a symmetric key request message
                        unsigned char uuid_buff[16] = {0};
                        hex_to_char_buff(uuid, uuid_buff);
                        std::vector<unsigned char> header = make_header(uuid_buff, 1, static_cast<int>(ClientMessageCodes::SEND_MSG_REQ), 21);
                        hex_to_char_buff(other_uuid, uuid_buff); 
                        std::vector<unsigned char> payload = sym_key_req_payload(uuid_buff);

                    //send the message to the server
                    try {
                        send_request(socket, header, payload);
                    } catch (const boost::system::system_error& e) {
                        std::cerr << "Symmetric key request message failed!" << e.code() <<  e.what() << "\n";
                        continue;
                    }

                    //wait for an aknowledge message from the server
                        ServerResponse server_data;
                        try {
                            server_data = recieve_answer(socket);
                        }
                        catch (const std::invalid_argument& e) {
                            std::cerr << "Invalid data received: " << e.what() << std::endl;
                            continue;
                        }

                        // this  something that the server does not do yet!!! - check response add code here!
                        if (static_cast<ServerMessageCodes>(server_data.code) != ServerMessageCodes::MSG_ERR)
                        {
                            std::cout << "Message sent to server successfuly!" << std::endl;
                        }
                        else
                            std::cout<<"Message reception failed! Erronous message received from server!" << std::endl;
                break;
                }
                case static_cast<unsigned int>(Menu::SendSymKey):
                {
                    if (first_reg)
                    {
                        std::cout << "User not registered. Please register client first!" << std::endl;
                        continue;
                    }

                    //get a username from the user
                    std::cout << "Enter a username to send a symetric key to: " << std::endl;
                    std::string other_username;
                    std::getline(std::cin, other_username);

                    //check if it exists
                    if (!client_list.is_user_in_list(other_username) )
                    {
                        std::cout << "User not found! Try updating the user list" << std::endl;
                        continue;
                    }

                    // check if we have a public key of the destination
                    if (!client_list.check_pub_key(other_username))
                    {
                        std::cout << "Did not recieve public key for this user yet!" << std::endl;
                        continue;
                    }

                    //get other uuid (destination)
                    std::string other_uuid = client_list.get_uuid(other_username);

                    //generate a symmetric key for this user
                    unsigned char sym_key[16] = {0};
                    AESWrapper aes(AESWrapper::GenerateKey(sym_key, 16), 16);
                    client_list.set_sym_key(other_username,sym_key);

                    // encode the symmetric key
                    char other_pub_key[160];
                    client_list.get_pub_key(other_username, other_pub_key);
                    RSAPublicWrapper rsapub(other_pub_key, 160);
                    std::string encrypted_sym_key = rsapub.encrypt((const char*)sym_key, sizeof(sym_key));

                    //build message
                    unsigned char uuid_buff[16] = {0};
                    hex_to_char_buff(uuid, uuid_buff);
                    std::vector<unsigned char> header = make_header(uuid_buff, 1, static_cast<int>(ClientMessageCodes::SEND_MSG_REQ), 149);
                    hex_to_char_buff(other_uuid, uuid_buff); 
                    std::vector<unsigned char> payload = sym_key_payload(uuid_buff, encrypted_sym_key);

                    //send the message to the server
                    try {
                        send_request(socket, header, payload);
                    } catch (const boost::system::system_error& e) {
                        std::cerr << "Symmetric key  message failed!" << e.code() <<  e.what() << "\n";
                        continue;
                    }

                    //wait for an aknowledge message from the server
                    ServerResponse server_data;
                    try {
                        server_data = recieve_answer(socket);
                    }
                    catch (const std::invalid_argument& e) {
                        std::cerr << "Invalid data received: " << e.what() << std::endl;
                        continue;
                    }

                    // this  something that the server does not do yet!!! - check response add code here!
                    if (static_cast<ServerMessageCodes>(server_data.code) != ServerMessageCodes::MSG_ERR)
                    {
                        std::cout << "Message sent to server successfuly!" << std::endl;
                    }
                    else
                        std::cout<<"Message reception failed! Erronous message received from server!" << std::endl;
                break;
                }   
                case static_cast<unsigned int>(Menu::SendText):
                {

                    if (first_reg)
                    {
                        std::cout << "User not registered. Please register client first!" << std::endl;
                        continue;
                    }

                    //get a username from the user
                    std::cout << "Enter a username to send a message to: " << std::endl;
                    std::string other_username;
                    std::getline(std::cin, other_username);

                    //check if it exists
                    if (!client_list.is_user_in_list(other_username) )
                    {
                        std::cout << "User not found! Try updating the user list" << std::endl;
                        continue;
                    }

                    //check if a symmetric key exists for this destination client
                    if(!client_list.check_sym_key(other_username))
                    {
                        std::cout << "No symmetric key for this user!" << std::endl;
                        continue;
                    }

                    //get other uuid (destination)
                    std::string other_uuid = client_list.get_uuid(other_username);

                    // get message from the user - convert string to an unsigned char!
                    std::cout << "Enter a text message to send: " << std::endl;
                    std::string msg_str;
                    std::getline(std::cin, msg_str);

                    // encode message
                    // get symmetric key for this user
                    unsigned char sym_key[16];
                    client_list.get_sym_key(other_username, sym_key);

                    // encode string
                    AESWrapper aes(sym_key, 16);
                    std::string ciphertext = aes.encrypt(msg_str.c_str(), msg_str.length());

                    // convert into an unsigned char array
                    int input_size = ciphertext.size();
                    unsigned char* buff = new unsigned char[input_size];
                    str_to_char_buff(ciphertext, buff);

                    // generate message
                    unsigned char uuid_buff[16] = {0};
                    hex_to_char_buff(uuid, uuid_buff);
                    int text_payload_size = 21 +  input_size;
                    std::vector<unsigned char> header = make_header(uuid_buff, 1, static_cast<int>(ClientMessageCodes::SEND_MSG_REQ), text_payload_size);
                    hex_to_char_buff(other_uuid, uuid_buff); 
                    std::vector<unsigned char> payload = text_msg_payload(uuid_buff, input_size, buff);
                    delete buff;

                    //send the message to the server
                    try {
                        send_request(socket, header, payload);
                    } catch (const boost::system::system_error& e) {
                        std::cerr << "Text message failed!" << e.code() <<  e.what() << "\n";
                        continue;
                    }


                    //wait for an aknowledge message from the server
                    ServerResponse server_data;
                    try {
                        server_data = recieve_answer(socket);
                    }
                    catch (const std::invalid_argument& e) {
                        std::cerr << "Invalid data received: " << e.what() << std::endl;
                        continue;
                    }

                    // this  something that the server does not do yet!!! - check response add code here!
                    if (static_cast<ServerMessageCodes>(server_data.code) != ServerMessageCodes::MSG_ERR)
                    {
                        std::cout << "Message sent to server successfuly!" << std::endl;
                    }
                    else
                        std::cout<<"Message reception failed! Erronous message received from server!" << std::endl;
                break;
                
                }
                    
                case static_cast<unsigned int>(Menu::WaitingMessages):
                {
                    
                    if (first_reg)
                    {
                        std::cout << "User not registered. Please register client first!" << std::endl;
                        continue;
                    }

                    // generate a message
                    unsigned char uuid_buff[16] = {0};
                    hex_to_char_buff(uuid, uuid_buff);
                    std::vector<unsigned char> header = make_header(uuid_buff, 1, static_cast<int>(ClientMessageCodes::PENDING_MSG_REQ), 0);
                    std::vector<unsigned char> payload; //empty payload for pending message request

                    //send the message to the server
                    try {
                        send_request(socket, header, payload);
                    } catch (const boost::system::system_error& e) {
                        std::cerr << "Pull message request failed!" << e.code() <<  e.what() << "\n";
                        continue;
                    }

                    //wait for a response from the server!
                    ServerResponse server_data;
                    try {
                        server_data = recieve_answer(socket);
                    }
                    catch (const std::invalid_argument& e) {
                        std::cerr << "Invalid data received: " << e.what() << std::endl;
                        continue;
                    }

                    
                    std::vector<unsigned char> data;
                    MessageType msg_type;
                    std::string source_uuid;

                    data = parse_data_msg(server_data.payload, msg_type, source_uuid);

                    while (msg_type != MessageType::NONE)
                    {

                        switch(msg_type)
                        {
                            case MessageType::TXT_MSG_SEND:
                            {

                                // check if this user exists
                                if(!client_list.is_uuid_in_list(source_uuid))
                                {
                                    std::cout << "Received a text message from an unknown user. Update user list!" << std::endl;
                                    goto loop_end;
                                }

                                std::string source_username = client_list.get_username(source_uuid);

                                // check if there is a symmetric key for this user
                                if(!client_list.check_sym_key(source_username))
                                {
                                    std::cout << "Cannot decrypt" << std::endl;
                                    goto loop_end;
                                }

                                unsigned char sym_key[16];
                                client_list.get_sym_key(source_username, sym_key);
                                std::string message = char_vec_to_str2(data, data.size());

                                AESWrapper aes(sym_key, 16);

                                std::string decrypted_msg = aes.decrypt(message.c_str(), message.length());

                                std::cout << "From: " << client_list.get_username(source_uuid) << std::endl;
                                std::cout << "Content:"<< std::endl;
                                std::cout << "<content>" << std::endl;
                                std::cout << decrypted_msg << std::endl;
                                std::cout << "-----<EOM>-----" << std::endl;
                                break;
                            }
                            case MessageType::SYM_KEY_REQ:
                            {
                                std::cout << "From: " << client_list.get_username(source_uuid) << std::endl;
                                std::cout << "Content:"<< std::endl;
                                std::cout << "<content>" << std::endl;
                                std::cout << "Request for symmetric key" << std::endl;
                                std::cout << "-----<EOM>-----" << std::endl;
                                break;
                            }
                            case MessageType::SYM_KEY_SEND:
                            {
                                // convert from vec to a buffer
                                std::string enc_sym_key;
                                enc_sym_key = char_vec_to_str2(data, 128);

                                //check if this user is in the client list
                                if(!client_list.is_uuid_in_list(source_uuid))
                                {
                                    std::cout << "Received a symmetric key from an unknown user. Refresh user list!" << std::endl;
                                    goto loop_end;
                                }

                                //get source username
                                std::string source_uname = client_list.get_username(source_uuid);

                                //decode symetric key - using my private key
                                RSAPrivateWrapper rsapriv(priv_key);
                                std::string other_sym_key;
                                other_sym_key = rsapriv.decrypt(enc_sym_key);

                                //save the sym key for this user
                                client_list.set_sym_key(source_uname, (unsigned char*)other_sym_key.c_str());

                                std::cout << "From: " << client_list.get_username(source_uuid) << std::endl;
                                std::cout << "Content:"<< std::endl;
                                std::cout << "<content>" << std::endl;
                                std::cout << "symmetric key received" << std::endl;
                                std::cout << "-----<EOM>-----" << std::endl;
                                break;
                            }
                            default:
                            {
                                std::cout << "Recevied bad message type!" << std::endl;
                                break;

                            }

                        }

                        //read next message
                        loop_end:
                        data = parse_data_msg(server_data.payload, msg_type, source_uuid);

                    }

                    break;
                }
                default:
                    break;
            }

        }


    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
