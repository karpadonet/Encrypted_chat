#include "ClientList.h"


//destructor
ClientList::~ClientList()
{
    clients.clear();
}

// add client
void ClientList::addClient(std::string uuid, std::string username)
{

    client_val new_client;
    new_client.username = username;
    new_client.uuid = uuid;

    clients.push_back(new_client);
    
}


//check if the user is in the lisy
bool ClientList::is_user_in_list(const std::string username) {

    for (int i =0; i < clients.size(); i++)
    {
        if (clients[i].username == username)
            return true;

    }

    return false;

}


//check if the user is in the list
bool ClientList::is_uuid_in_list(const std::string uuid) {

    for (int i =0; i < clients.size(); i++)
    {
        if (clients[i].uuid == uuid)
            return true;

    }

    return false;

}

// get uuid
std::string ClientList::get_uuid(const std::string username) {

    for (int i =0; i < clients.size(); i++)
    {
        if (clients[i].username == username)
            return clients[i].uuid;

    }

    return "";

}




// get public key
void ClientList::get_pub_key(const std::string username, char * buff)
{

    client_val temp;
    bool found = false;


    for (int i =0; i < clients.size(); i++)
    {
        if (clients[i].username == username)
        {
            found = true;
            temp = clients[i];

        }
            
    }

    //copy the key into the buffer
    if (found)
    {

        for (int i=0; i < 160; i++)
        {
            buff[i] = temp.pub_key[i];
        }

    }

} 


// get symmetric key
void ClientList::get_sym_key(const std::string username, unsigned char * buff)
{

    client_val temp;
    bool found = false;


    for (int i =0; i < clients.size(); i++)
    {
        if (clients[i].username == username)
        {
            found = true;
            temp = clients[i];

        }
            
    }

    //copy the key into the buffer
    if (found)
    {

        for (int i=0; i < 16; i++)
        {
            buff[i] = temp.sym_key[i];
        }

    }

} 


//update public key
void ClientList::set_pub_key(const std::string username, char * buff){


    for (int i = 0; i < clients.size(); i++)
    {
        if (clients[i].username == username)
        {
            for( int j = 0; j < 160 ; j++) {

                clients[i].pub_key[j] = buff[j];
                clients[i].pub_key_exist = true;
            }

        }
            
    }


}


// update symmetric key
void ClientList::set_sym_key(const std::string username, unsigned char * buff) {

    for (int i = 0; i < clients.size(); i++)
    {
        if (clients[i].username == username)
        {
            for( int j = 0; j < 16 ; j++) {

                clients[i].sym_key[j] = buff[j];
                clients[i].sym_key_exist = true;
            }

        }
            
    }

}


//get username
std::string ClientList::get_username(const std::string uuid) {


    for (int i = 0; i < clients.size(); i++)
    {
        if (clients[i].uuid == uuid)
        {
            return clients[i].username;
        }

    }
    return "";
}



// check public key
bool ClientList::check_pub_key(const std::string username) {

    for (int i = 0; i< clients.size(); i++)
    {
        if (clients[i].username == username)
        {
            return clients[i].pub_key_exist;
        }
    }


    return false;
}

// check symmetric key
bool ClientList::check_sym_key(const std::string username) {

    for (int i = 0; i< clients.size(); i++)
    {
        if (clients[i].username == username)
        {
            return clients[i].sym_key_exist;
        }
    }


    return false;

}
