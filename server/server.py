import socket
import selectors
import messageParser as mp
import Logger
from clientList import Client, ClientList
from messageList import MessageList

# param defines
DEFAULT_PORT = 1357
SERVER_VERSION = 1
PORT_CONFIG_FILE = "myport.info"
MIN_PORT = 0
MAX_PORT = 65535
SOCKET_BACKLOG = 10  # number of queued connection on servers socket
RECV_BUFF_SIZE = 1500

# selector
sel = selectors.DefaultSelector()
log = Logger.Logger("server_log")
server_client_list = ClientList()
message_list = MessageList()

# selector functions
def accept(s: socket.socket, mask) -> None:
    """
    Function accept handles a new connection event to the socket "sock".

    :param s: current socket
    :param mask: bitmask variable which includes the event which happened (read, connect, write)
    :return: NA
    """
    log.save_entry(f"accepted a new connection: {s}")

    conn, addr = s.accept()  # Should be ready
    print('accepted', conn, 'from', addr)
    conn.setblocking(False)
    sel.register(conn, selectors.EVENT_READ, read)

def read(conn: socket.socket, mask) ->None:
    """
    Function read is being called each time a new message arrives to socket conn. The function handles the read event.

    :param conn: socket
    :param mask: bitmask variable which includes the event which happened (read, connect, write)
    :return:
    """
    print("Got a message from a client!")

    try:
        data = conn.recv(RECV_BUFF_SIZE)
    except (ConnectionResetError, ConnectionAbortedError, ConnectionRefusedError, socket.timeout) as e:
        # handle closing a connection in case of sudden disconnetion
        log.save_entry(f"Client disconnected: ({conn})")
        print(f"Client disconnected: ({conn})")
        print('closing', conn)
        sel.unregister(conn)
        conn.close()
        return

    if data:

        # parse message header
        client_id, version, client_code, payload_size = mp.get_message_header(data)

        # first check the validity of the message
        if client_code == mp.ClientMessageCode.UNDEFINED.value:
            log.save_entry(f"Erroneous message received from {conn}")
            conn.send(mp.gen_err_message(SERVER_VERSION)) # send error message back immediately
            return

        # handle user registration message
        if client_code == mp.ClientMessageCode.REGISTER.value:
            # parse payload
            username, pub_key = mp.parse_register_message(data)

            if server_client_list.uname_is_in_list(username):
                log.save_entry("Error! Tried to register an existing username")
                conn.send(mp.gen_err_message(SERVER_VERSION)) # send error message back immediately
                return

            # if the username does not exist in the client list add it and return the newly generated client id
            new_id = server_client_list.add_client(username, pub_key)

            # add register success message to the message list
            reg_ack_msg = mp.gen_reg_ack_message(SERVER_VERSION, new_id)
            conn.send(reg_ack_msg)
            return
        else:  # for all other message codes

            if not server_client_list.uuid_is_in_list(client_id):
                log.save_entry("Error Tried to send message from an unregistered user")
                conn.send(mp.gen_err_message(SERVER_VERSION)) # send error message back immediately
                return

            if client_code == mp.ClientMessageCode.USER_LIST_REQ.value:
                res_client_list = server_client_list.get_user_list()
                user_list_msg = mp.gen_user_list_message(SERVER_VERSION,res_client_list,client_id)
                conn.send(user_list_msg)
                return

            if client_code == mp.ClientMessageCode.PUBLIC_KEY_REQ.value:
                req_client_id = mp.parse_public_key_message(data)

                if not server_client_list.uuid_is_in_list(req_client_id):
                    log.save_entry("Error! Asked a public key for a non existant user")
                    conn.send(mp.gen_err_message(SERVER_VERSION))
                else:
                    # get public key for the client id
                    req_key = server_client_list.get_public_key_by_uuid(req_client_id)
                    public_key_msg = mp.gen_pub_key_message(SERVER_VERSION, req_client_id, req_key)
                    conn.send(public_key_msg)
                return

            if client_code == mp.ClientMessageCode.SEND_MSG_REQ.value:
                # parse the message
                dest_client_id, msg_type, content = mp.parse_msg_req_message(data)

                # check if the dest client id exists
                if not server_client_list.uuid_is_in_list(dest_client_id):
                    log.save_entry("Sending message request to an unregistered client")
                    conn.send(mp.gen_err_message(SERVER_VERSION))  # send error message back immediately
                    pass
                else:
                    message_list.add_message(dest_client_id,client_id,msg_type, content)
                    msg_sent_msg = mp.gen_msg_sent_ack_msg(SERVER_VERSION, dest_client_id, message_list.get_last_message_id())
                    conn.send(msg_sent_msg)
                return

            if client_code == mp.ClientMessageCode.PENDING_MSG_REQ.value:

                # TODO - test this!!!

                # generate a data message header
                data_msg = mp.gen_data_msg(SERVER_VERSION)

                # pull all the messages and send them to the client!
                src_client_id, msg_id, msg_type, content = message_list.get_message_by_uuid(client_id)

                while msg_type != mp.MessageType.UNDEFINED:
                    mp.concat_to_data_msg(data_msg,src_client_id, msg_id,msg_type,content)
                    src_client_id, msg_id, msg_type, content = message_list.get_message_by_uuid(client_id)

                conn.send(data_msg)
                return

    else:
        # handle closing a connection in case of sudden disconnetion
        log.save_entry(f"Client disconnected: ({conn})")
        print(f"Client disconnected: ({conn})")
        print('closing', conn)
        sel.unregister(conn)
        conn.close()
        return


if __name__ == "__main__":
    print("Starting server for messageU application")
    port = DEFAULT_PORT
    valid_port = False
    log.save_entry("Starting server")

    try:
        file = open(PORT_CONFIG_FILE, "r")
        for line in file:
            # assuming the port info line is of structure:
            # "port=<number>" space and tab are allowed
            if "port" in line:
                line = (line.replace(" ", "")).replace("\t", "")
                vals = line.split("=")
                if len(vals) == 2:
                    # check second value is an integer number
                    if vals[1].isnumeric():
                        # check that the port number is valid
                        temp_port = int(vals[1], 10)
                        if temp_port >= MIN_PORT and temp_port <= MAX_PORT:
                            valid_port = True
                            port = temp_port
                            break
                if not valid_port:
                    print(f"Invalid port number in {PORT_CONFIG_FILE}. Using default port num {DEFAULT_PORT}")
                    log.save_entry(f"Invalid port number in {PORT_CONFIG_FILE}. Using default port num {DEFAULT_PORT}")
                    break
        file.close()
    except (FileNotFoundError, PermissionError, OSError):
        print(f"Failed to open {PORT_CONFIG_FILE}. Using default port num {DEFAULT_PORT}")
        log.save_entry(f"Failed to open {PORT_CONFIG_FILE}. Using default port num {DEFAULT_PORT}")

    # create a TCP socket and selector objects
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        sock.bind(("0.0.0.0", port))
        sock.listen(SOCKET_BACKLOG)
        sock.setblocking(False)
        sel.register(sock, selectors.EVENT_READ, accept)  # connect socket to selector
    except OSError as e:
        log.save_entry(f"Socket error while binding to port {port}: {e}")
        print(f"Socket error while binding to port {port}: {e}")
        exit(1)

    # loop over all events in the selector
    while True:
        events = sel.select()
        for key, mask in events:
            callback = key.data
            callback(key.fileobj, mask)
