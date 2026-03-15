"""
messageParser includes function which parse messages received from a client
and buffers of messages to be sent to a client
"""

from enum import Enum
HEADER_SIZE = 23
SERVER_HEADER_SIZE = 7

class ClientMessageCode(Enum):
    REGISTER = 600
    USER_LIST_REQ = 601
    PUBLIC_KEY_REQ = 602
    SEND_MSG_REQ = 603
    PENDING_MSG_REQ = 604
    UNDEFINED = 0

class MessageType(Enum):
    SYM_KEY_REQ = 1
    SYM_KEY_SEND = 2
    TXT_MSG_SEND = 3
    FILE_SEND = 4
    UNDEFINED = 5

class SeverMessageCode(Enum):
    REGISTER_ACK = 2100
    USER_LIST = 2101
    PUBLIC_KEY = 2102
    MSG_SENT = 2103
    MSG_LIST = 2104
    ERROR = 9000


def get_message_header(buffer: bytes) -> (bytearray, int, ClientMessageCode, int):
    """
    Function receives a byte array buffer and returns the values in the message header.
    The function also checks the header and the message for correctness. If the message is erroneous
    the function sets the returned ClientMessageCode to UNDEFINED

    :param buffer -  an array of bytes
    :return: ClientID, version, ClientMessageCode, payload size
    """
    message_good_f = True
    client_id = bytes()
    version = 0
    client_code = ClientMessageCode.UNDEFINED
    payload_size = 0

    # check buffer length - should include at least the header
    # 16 bytes for client_id, 1 bytes for version, 2 bytes for the code, and 4 bytes for payload size == 23
    if len(buffer) < HEADER_SIZE:
        message_good_f = False
    else:
        client_id = buffer[:16]

        version = buffer[16]
        if version > 2:
            message_good_f = False

        # ClientMessageCode - check the message code is valid
        client_code = int.from_bytes(buffer[17:19], byteorder="little", signed=False)
        valid_codes = [ClientMessageCode.REGISTER.value, ClientMessageCode.USER_LIST_REQ.value,
                       ClientMessageCode.PUBLIC_KEY_REQ.value,
                       ClientMessageCode.SEND_MSG_REQ.value,  ClientMessageCode.PENDING_MSG_REQ.value]

        if client_code not in valid_codes:
            message_good_f = False

        # check that the payload size is correct!
        payload_size = int.from_bytes(buffer[19:23], byteorder="little", signed=False)
        if payload_size > len(buffer) - HEADER_SIZE:
            message_good_f = False

    if not message_good_f:
        return bytearray(), 0, ClientMessageCode.UNDEFINED, 0
    else:
        return client_id, version, client_code, payload_size


def parse_register_message(buffer: bytes) -> (str, bytearray):
    """
    Function returns the username and a public key from a registration message payload

    :param buffer: a registration message from the client
    :return:
    """
    payload = buffer[HEADER_SIZE:]
    username = payload[0:255].decode("ascii")
    public_key = bytearray(payload[255:])

    return username, public_key

def parse_public_key_message(buffer: bytes) -> (bytearray):
    """
    Function returns the client id for a public key request.

    :param buffer: a public key request message
    :return: client_id for which the key should be found
    """
    payload = buffer[HEADER_SIZE:]
    return bytearray(payload)

def parse_msg_req_message(buffer: bytes) -> (bytearray, MessageType, bytearray ):
    """
    Function returns parses a message request functions and returns the fields:
    destination client id, message type, msg_size and the message content

    :param buffer:
    :return: destination client id, message type, msg_size and the message content
    """
    payload = buffer[HEADER_SIZE:]
    dest_client_id = payload[0:16]

    if payload[16] < 5:
        msg_type = MessageType(payload[16])
    else:
        msg_type = MessageType.UNDEFINED

    msg_cont = payload[17:]

    return dest_client_id, msg_type, msg_cont

def gen_err_message(version: int) -> bytes:
    """
    Function generates a bytes data type with a server error message reply.
    Message structure is as follows:
    version - 1 byte - server version id
    code - 2 bytes -  error message code == 9000
    payload size - 4 bytes -  == 0

    :param version - current server version
    :return: bytes - error message
    """

    msg = bytearray(SERVER_HEADER_SIZE)
    msg[0] = version
    msg[1:3] = SeverMessageCode.ERROR.value.to_bytes(2, byteorder="little")
    msg[3:7] = [0] * 4

    return bytes(msg)

def gen_reg_ack_message(version: int, client_id: bytearray) -> bytes:
    """
    Function generates a bytes data type with a registry success message.
    Message structure is as follows:
    version - 1 byte - server version id
    code - 2 bytes -  registry success code == 2100
    payload size - 4 bytes -  == 16
    payload = 16 bytes = generated client id

    :param version - current server version
    :param client_id:
    :return: bytes - registration success message
    """
    msg = bytearray(SERVER_HEADER_SIZE + 16)
    msg[0] = version
    msg[1:3] = SeverMessageCode.REGISTER_ACK.value.to_bytes(2, byteorder="little")
    msg[3:7] = (16).to_bytes(4, byteorder="little")
    msg[7:] = client_id

    return bytes(msg)

def gen_user_list_message(version: int, client_list: list[tuple[bytearray, str]], cur_client_id: bytearray) -> bytes:
    """
    Function generates a bytes data type with a list of user names and client ids
    Message structure is as follows:
    version - 1 byte - server version id
    code - 2 bytes -  user list message code == 2101
    payload size - 4 bytes -  == (number of users - 1)*(16+255)
    payload = repeating sequence of (client_id, username)

    :param version: server version
    :param client_list:
    :param cur_client_id
    :return: bytes - message with above structure
    """
    num_of_users = len(client_list)
    size_of_msg = SERVER_HEADER_SIZE + (num_of_users - 1)*(255 + 16)
    msg = bytearray(size_of_msg)

    # message header
    msg[0] = version
    msg[1:3] = SeverMessageCode.USER_LIST.value.to_bytes(2, byteorder="little")
    msg[3:7] = ((num_of_users - 1)*(255 + 16)).to_bytes(4, byteorder="little")

    # payload
    entry_size = 255 + 16
    i = 0
    for entry in client_list:
        if entry[0] != cur_client_id:
            msg[SERVER_HEADER_SIZE + entry_size*i:SERVER_HEADER_SIZE + entry_size*i + 16] = entry[0]
            msg[SERVER_HEADER_SIZE + entry_size*i + 16: SERVER_HEADER_SIZE + entry_size*(i+1)] = entry[1].encode('ascii')  # TODO - issue. convert str to bytes!
            i+=1
    return bytes(msg)


def gen_pub_key_message(version: int, req_client_id: bytearray, req_pub_key: bytearray) -> bytes:
    """
    Function generates a bytes data type with a user_id and its public key.
    Message structure is as follows:
    version - 1 byte - server version id
    code - 2 bytes -  public key message code == 2102
    payload size - 4 bytes -  ==  176
    payload = [cleint_id, public_key]

    :param version: server version
    :param req_client_id: the requested clients id
    :param req_pub_key: the requested public key
    :return: bytes - message with above structure
    """
    size_of_msg = SERVER_HEADER_SIZE + 16 + 160
    msg = bytearray(size_of_msg)

    # message header
    msg[0] = version
    msg[1:3] = SeverMessageCode.PUBLIC_KEY.value.to_bytes(2, byteorder="little")
    msg[3:7] = (16 + 160).to_bytes(4, byteorder="little")

    # payload
    msg[7: 7+16] = req_client_id
    msg[7+16:] = req_pub_key

    return bytes(msg)

def gen_data_msg(version: int) -> bytearray:
    """
    Function gen_data_msg generates the header for a data message.

    :param version:
    :return:
    """
    msg = bytearray(SERVER_HEADER_SIZE)

    # message header
    msg[0] = version
    msg[1:3] = SeverMessageCode.MSG_LIST.value.to_bytes(2, byteorder="little")
    msg[3:7] = (0).to_bytes(4, byteorder="little")

    return msg



def concat_to_data_msg(data_msg: bytearray, source_id: bytearray, msg_id: int, msg_type: MessageType, content: bytes):
    """
    Function concat_to_data_msg to data message concats a data message to a given data message.

    :param data_msg:
    :param source_id:
    :param msg_id:
    :param msg_type:
    :param content:
    :return:
    """

    msg_size = 16 + 1 + 4 + len(content)
    msg = bytearray(msg_size)
    msg[0:16] = source_id
    msg[16:20] = msg_id.to_bytes(4, byteorder="little")
    msg[20] = msg_type.value
    msg[21:] = content

    # expand data_msg by added content!
    data_msg += msg

    # update the payload size
    data_msg[3:7] = (len(data_msg) - 7).to_bytes(4, byteorder="little")

def gen_msg_sent_ack_msg(version: int, dest_id: bytearray, msg_id: int) -> bytes:
    """
    Function creates a bytes array to be sent as a data message to a client in the format of a send ack message

    The structure of the message is:
    version - 1 byte - server version id
    code - 2 bytes -  public key message code == 2102
    payload size - 4 bytes -  ==
    payload = [dest_client_id - 16 bytes, message_id - 4 bytes]

    :param version:
    :param dest_od:
    :param msg_id:
    :return:
    """

    # calc the size of the message
    msg_size = SERVER_HEADER_SIZE + 20
    msg = bytearray(msg_size)

    # message header
    msg[0] = version
    msg[1:3] = SeverMessageCode.MSG_SENT.value.to_bytes(2, byteorder="little")
    msg[3:7] = (20).to_bytes(4, byteorder="little")

    # payload
    msg[7:23] = dest_id
    msg[23:27] = msg_id.to_bytes(4, byteorder="little")

    return bytes(msg)










