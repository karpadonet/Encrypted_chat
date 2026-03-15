from datetime import datetime

class Logger:
    """
    class logger is used to save server debug information in a log file
    """

    def __init__(self, log_name):

        # open a file for writing with the current date and time
        date_string = datetime.now().strftime("%Y-%m-%d_%H_%M_%S")
        file_name = f"{log_name}_{date_string}.log"
        self.file = open(file_name,"w")
        self.line_count = 0

    def save_entry(self, message: str) -> None:
        """
        Function saves a line to the log in the following format:

        <entry number>, <date>, <time>, message

        :param message: a log message to be saved to the log file
        :return:
        """

        date = datetime.now().strftime("%Y-%m-%d")
        time = datetime.now().strftime("H:%M:%S")
        line = f"{self.line_count},{date},{time},{message}\n"
        self.file.write(line)
        self.file.flush()
        self.line_count+=1

    def close_log(self) -> None:
        """
        Function closeLog closes the log file.

        :return:
        """
        self.file.close()