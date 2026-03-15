#include "helper_funcs.h"
#include <algorithm>
#include <iostream>

//check if a string made of digits
bool is_digit(std::string& s) {
    for (unsigned char c : s) {
        if (!std::isdigit(c)) {
            return false;
        }
    }
    return true;
}

//check if ip format is correct
bool is_ip_add(std::string& s){


    int dot_counter = 0;
    bool prev_dot = true;
    int num_counter = 0;
    int dig_counter = 0;
    int sub_number = 0;

    for (unsigned char c: s)
    {
        //check this is a digit or a '.'
        if (!(std::isdigit(c) || c=='.'))
            return false;

        // check dot conditions
        if (c == '.')
        {
            if (prev_dot) {
                return false;
            }
            else {
                prev_dot = true;
                dot_counter++;
            }

        }

        //check digit conditions
        if (std::isdigit(c))
        {
            if (prev_dot)
            {
                prev_dot = false;
                num_counter++;
                dig_counter=0;
                sub_number = c - '0';
            }
            else
            {
                dig_counter++;
                sub_number = 10*sub_number + c - '0';

                if (dig_counter > 3 || sub_number > 255)
                {
                    return false;
                }

            }
        }

    }

    if (num_counter > 4 || dot_counter > 3)
        return false;

    return true;

}

//whitespace delete at beginning and end
std::string trim(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
        s.erase(s.begin());
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.erase(s.size()-1, 1);
    return s;
}


//check if a username is valid
bool is_valid_username(const std::string& s) {
    if (s.empty() || s.size() > UNAME_LEN - 1)
        return false;
    return true;
}


std::vector<unsigned char> convert_le(unsigned long long num, int byte) {
    std::vector<unsigned char> result;
    for (int i = 0; i < byte; i++) {
        unsigned char oneByte = num >> (8 * i);
        result.push_back((char)oneByte);
    }
    return result;
}

bool is_valid_uuid(const std::string& s) {

    int s_len = s.size(); // TODO - debug

    //check uuid length
    if (s.size() != UUID_LEN)
        return false;

    //check content - hexadecimal value
   for (unsigned char c: s)
   {
        unsigned low_c = std::tolower(c);

        if ((low_c >='a' && low_c <='z') || (low_c >='0' && low_c <= '9'))
            continue;
        else
            return false;
   }

    return true;    

}

//check if a uuid read from file is valid
bool is_valid_key(const std::string& s) {

    int len = s.size();

    for (unsigned char c: s)
    {
        unsigned low_c = std::tolower(c);

        if (!((low_c >='a' && low_c <='z') || (low_c >='0' && low_c <= '9') || (low_c == '+') || (low_c == '/') || (low_c == '=') || (low_c == '\n')))
            return false;
    }

    return true;
}

//convert char value to a hexadecimal string representation
std::string char_to_hex(unsigned char c)
{
    std::string res = "";

    unsigned char tmp = c;

    if (c == 0)
        return "00";

    while (c!=0)
    {
        int dig = c % 16;
        c = c / 16;

        if (dig >= 0 && dig <= 9)
        {
            res.push_back('0'+ dig);
        }
        else
        {
            res.push_back('a'+ dig - 10);
        }

    }


    if (tmp > 16)
        return res;
    else
        return "0" + res;
}

//convert an array of chars to a string with hexadecimal representation
std::string char_vec_to_hex(std::vector<unsigned char> vals, int len)
{
    std::string res_str = "";


    for (int i=0; i < len; i++)
    {

        res_str = res_str + char_to_hex(vals[i]);

    }

    return res_str;
}


//convert an array of chars to a string with hexadecimal representation
std::string char_buff_to_hex(char * vals, int len)
{
    std::string res_str = "";


    for (int i=0; i < len; i++)
    {

        res_str = res_str + char_to_hex(static_cast<unsigned char>(vals[i]));

    }

    return res_str;
}

// hex string to char buffer
void hex_to_char_buff(std::string str, unsigned char * buff)
{
    // assuming the buffer is large enough - should be handled above

    int buff_ind = 0;

    for (int i = 0; i < str.size(); i++) {

        unsigned char c = std::tolower(str.at(i));
        unsigned char dig;

        if (c >= '0' && c <= '9')
        {
            dig = c - '0';
        }
        else if (c >= 'a' && c <='f')
        {
            dig = 10 + c - 'a';
        }
        else
            dig = 15;  // faulty value!!!

        if (i % 2 == 0)
        {
            // MSB
            buff[buff_ind] = 16*dig;
        }
        else{
            buff[buff_ind] += dig;
             buff_ind++;
        }

    }

}

//conver a vector of unsigned char to a string 
std::string char_vec_to_str(std::vector<unsigned char> vals, int len) {

    std::string res_str = "";

    for (int i = 0; i< len && vals[i] != 0 ; i++ ) {

        res_str.push_back(vals[i]);
    }

    return res_str;
}

std::string char_vec_to_str2(std::vector<unsigned char> vals, int len) {

        std::string res_str = "";

    for (int i = 0; i< len ; i++ ) {

        res_str.push_back(vals[i]);
    }

    return res_str;

}


//convert a vector of chars to a unsigned char array
void char_vec_to_buff(std::vector<unsigned char> vals, unsigned char * buff) {

    for (int i = 0; i < vals.size(); i++) {
        buff[i] = vals[i];
    }

}



//convert string to an unsigned char array
void str_to_char_buff(std::string str, unsigned char * buff) {

    //assuming buffer is large enough - handled outside this function

    for (int i = 0; i < str.size(); i++)
    {
        buff[i] = static_cast<unsigned char>(str.at(i));

    }

}