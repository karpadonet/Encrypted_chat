import socket
from datetime import datetime

ID_LEN = 16
USERNAME_LEN = 255
KEY_LEN = 160


class Client:
    """
    Class client describes a client which has the following properties:
    ID - unique 16 byte identifier
    UserName - 255 byte string
    PublicKey - 160 byte encryption key
    LastSeen - date and time field
    """

    def __init__(self, id: bytearray, user_name: str, key: bytearray):
        """
        constructor

        :param id: unique 16 byte identifier
        :param user_name: 255 byte string representing username
        :param key: public encryption key
        """

        if len(id) == ID_LEN:
            self.id = bytearray(id)
        else:
            raise RuntimeError("Bad client id param")

        if len(user_name) <= USERNAME_LEN:
            self.user_name = str(user_name)
        else:
            raise RuntimeError("Bad user name param")

        if len(key) == KEY_LEN:
            self.key = bytearray(key)
        else:
            raise RuntimeError("Bad public key param")

        # save the current time
        self.last_seen =  datetime.now().strftime("%Y-%m-%d_%H:%M:%S")

    def update_last_seen(self):
        """
        Function updates the time and date in which the cleint was last seen
        :return:
        """
        self.last_seen =  datetime.now().strftime("%Y-%m-%d_%H:%M:%S")

    def __eq__(self, other: object) -> bool:
        """
        Function compares this client to a different given client.
        Clients are considered the same if they have the same client_id

        :param other: Client
        :return:
        """
        if isinstance(other, Client):
            return self.id == other.id
        else:
            return NotImplemented


class ClientList:
    """
    class ClientList stores a list of clients which registered to the server.

    Additionally, class ClientList stores a dictionary which connects between a socket and a specific client
    """
    def __init__(self):
        # create an empty dictionary for storing clients which are logged_in
        self.client_list = list()

        # last client id
        self.last_client_id = bytearray(16)

        #init last client id
        for i in range(16):
            self.last_client_id[i] = 0


    def add_client(self, username: str, key: bytearray) -> bytearray:
        """
        Function adds a new client to the client list if the given user_name is not in use.

        Function generates a new unique client id!

        In case the user_name is already used function throws an exception.
        :return: bytearray - client_id for the newly added client
        """

        client_found = False
        for client in self.client_list:
            if client.user_name == username:
                client_found = True

        if not client_found:
            pass
            # generate a new user id
            self.update_user_id()
            new_id = bytearray(self.last_client_id)

            # create a new client object
            new_client = Client(new_id, username, key)

            # add it to the client list
            self.client_list.append(new_client)

            return new_id
        else:
            raise RuntimeError("username already exists in the server")

    def update_user_id(self) -> None:
        """
        Function adds +1 the last_client_id
        :return:
        """

        last_ind = 0

        for i in range(len(self.last_client_id)):
            if self.last_client_id[i] != 255:
                last_ind = i
                break
        self.last_client_id[last_ind]+=1


    def uname_is_in_list(self, username: str) -> bool:
        """
        Function checks if this client username has already registered to the client list

        :return: True if the username exists, False - otherwise
        """

        for client in self.client_list:
            if client.user_name == username:
                return True
        return False

    def uuid_is_in_list(self, id: bytearray) -> bool:
        """
        Function checks if this client has already registered to the client list - comparison by uuid

        :return: True if the username exists, False - otherwise
        """
        for client in self.client_list:
            if client.id == id:
                return True

        return False


    def get_user_list(self) -> list[tuple[bytearray, str]]:
        """
        Function returns a list of client_ids and usernames which are have been registered.

        :return: list of client_ids (bytearray) and usernames
        """
        ret_list = list()

        for client in self.client_list:
            ret_list.append((client.id, client.user_name))

        return ret_list


    def get_public_key_by_uuid(self, client_id: bytearray) -> bytearray:
        """
        Function returns the public key of client_id

        :param client_id: user id
        :return:
        """

        for client in self.client_list:
            if client.id == client_id:
                return client.key

        return bytearray()

