from messageParser import SeverMessageCode, MessageType

MAX_MESSAGES = 10000  # maximal number of messages the server can store in the server list

class Message:
    """
    Class message represents a message which is to be sent to the client
    """

    def __init__(self, _id: int, to_client: bytearray, from_client: bytearray, msg_type: MessageType, content: bytes):
        """
        constructor
        """
        self.id = _id
        self.to_client = bytearray(to_client)
        self.from_client = bytearray(from_client)
        self.type = msg_type
        self.content = content

class MessageList:

    def __init__(self):
        """
        constructor
        """
        self.last_id = 0
        self.message_list = list()

    def add_message(self, to_client: bytearray, from_client: bytearray, msg_type: MessageType, msg: bytes) -> None:
        """
        Function add_message adds a message to the message list.

        :return: None
        """

        new_msg = Message(self.last_id, to_client, from_client, msg_type, msg)
        self.message_list.append(new_msg)
        self.last_id = (self.last_id + 1) % MAX_MESSAGES


    def get_message_by_uuid(self, client_id: bytearray) -> (bytearray, int, MessageType):
        """
        Function get_message_by_uuid searches for the first message which destination is client_id, removes it
        and returns its: source client id, unique message id, message type, message size and content!

        :param client_id: bytearray - client id of destination client
        :return: source client id, unique message id, message type and content!
        """
        # function needs to return -
        src_client_id = bytearray()
        msg_id = 0
        msg_type = MessageType.UNDEFINED
        content = bytearray()

        for msg in self.message_list:
            if msg.to_client == client_id:
                src_client_id = msg.from_client
                msg_id = msg.id
                msg_type = msg.type
                content = msg.content
                self.message_list.remove(msg)
                return src_client_id, msg_id, msg_type, content


        return src_client_id, msg_id, msg_type, content


    def get_last_message_id(self):
        """
        Function returns the message id of the last message stored in the server message id list

        :return: message id
        """
        return self.last_id

