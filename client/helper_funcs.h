#ifndef HELPER_F
#define HELPER_F

#define UUID_LEN 32  // 16 bytes == 32 characters
#define UNAME_LEN 255  

#include <string>
#include <vector>

//check if a string made of digits
bool is_digit(std::string& s);

//check if ip format is correct
bool is_ip_add(std::string& s);

//check if a private/public key is valid
bool is_valid_key(const std::string& s);

//check if a username is valid
bool is_valid_username(const std::string& s);

//convert to little endian
std::vector<unsigned char> convert_le(unsigned long long num, int byte);

//whitespace delete at beginning and end
std::string trim(std::string s);

//check if a uuid read from file is valid
bool is_valid_uuid(const std::string& s);

//convert char value to a hexadecimal string representation
std::string char_to_hex(char c);

//convert a vector of chars to a string with hexadecimal representation
std::string char_vec_to_hex(std::vector<unsigned char> vals, int len);

//convert a vector of chars to a unsigned char array
void char_vec_to_buff(std::vector<unsigned char> vals, unsigned char * buff);

//convert an array of chars to a string with hexadecimal representation
std::string char_buff_to_hex(char * vals, int len);

//conver a vector of unsigned char to a string 
std::string char_vec_to_str(std::vector<unsigned char> vals, int len);

//conver a vector of unsigned char to a string 
std::string char_vec_to_str2(std::vector<unsigned char> vals, int len);

// hex string to char buffer
void hex_to_char_buff(std::string str, unsigned char * buff);

//convert string to an unsigned char array - TODO
void str_to_char_buff(std::string str, unsigned char * buff);


#endif