cmake_minimum_required(VERSION 3.16)
project(final_maman_15 CXX)
set(CMAKE_CXX_STANDARD 17)

if (MINGW)
    add_compile_options(-march=native -mrdrnd)
endif()

add_executable(final_maman_15 main.cpp helper_funcs.cpp AESWrapper.cpp Base64Wrapper.cpp RSAWrapper.cpp message_parser.cpp ClientList.cpp)

# Your local Boost headers
target_include_directories(final_maman_15 PRIVATE
        "C:/local/boost_1_89_0"
)

# === CRYPTOPP ===
set(CRYPTOPP_ROOT "C:/local/cryptopp890")
target_include_directories(final_maman_15 PRIVATE ${CRYPTOPP_ROOT})
target_link_directories(final_maman_15 PRIVATE ${CRYPTOPP_ROOT})
target_link_libraries(final_maman_15 PRIVATE cryptopp)

# Windows sockets
if(WIN32)
    target_link_libraries(final_maman_15 PRIVATE ws2_32)
endif()


