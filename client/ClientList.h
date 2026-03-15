#ifndef CLIENT_LIST
#define CLIENT_LIST

#include <vector>
#include <string>


struct client_val {
    char pub_key[160] = {0};
    unsigned char sym_key[16] = {0};
    bool pub_key_exist = false;
    bool sym_key_exist = false;
    std::string uuid;
    std::string username;
};


class ClientList {
    private:
        std::vector<client_val> clients;

    public:

        // use default constructor
        //ClientList();

        //destructor
        ~ClientList();

        // add client
        void addClient(std::string uuid, std::string username);

        //check if the user is in the list
        bool is_user_in_list(const std::string username);

        //check if the user is in the list
        bool is_uuid_in_list(const std::string uuid);

        // get uuid
        std::string get_uuid(const std::string username);

        //get username
        std::string get_username(const std::string uuid);

        // get public key
        void get_pub_key(const std::string username, char * buff);

        // get symmetric key
        void get_sym_key(const std::string username, unsigned char * buff);

        // check public key
        bool check_pub_key(const std::string username);

        // check symmetric key
        bool check_sym_key(const std::string username);

        //update public key
        void set_pub_key(const std::string username, char * buff);

        // update symmetric key
        void set_sym_key(const std::string username, unsigned char * buff);

};


#endif