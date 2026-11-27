cmake_minimum_required(VERSION 3.22.1)
project(test_main)

set(CMAKE_CXX_STANDARD 14)

add_compile_definitions(
        NDEBUG
        WG_PRINT_SPACE_ENABLE=true
        #SHOW_DEBUG_LOGS
)

# 如果 fmt 尚未导入，则导入
if(NOT TARGET fmt::fmt)
    include(FetchContent)
    FetchContent_Declare(
            fmt
            URL "${CMAKE_CURRENT_SOURCE_DIR}/../../thirty_libs/fmt-12.2.0.zip"
    )
    FetchContent_MakeAvailable(fmt)
endif()


# 创建测试可执行文件
add_executable(test_main test_main.cpp
        key_pair_gen.cpp
        test_noise_handshake.cpp
        test_tools.cpp
        test_noise.cpp
        test_params.h
        test_dns.cpp
        test_cookie.cpp
        test_allowedips.cpp
        test_device.cpp
        test_byteorder.cpp
        test_conf_corpus.cpp
        test_device_connectivity.cpp
        test_mesh_relay.cpp
        test_handshake_guards.cpp
        test_mesh_perf.cpp
        test_socket_port.cpp
        test_peer_stale.cpp
        test_peer_domain.cpp
        test_icmp_echo.cpp
)

# 链接被测库 + GTest 主函数 + fmt库
target_link_libraries(${PROJECT_NAME} PRIVATE
        GTest::gtest_main   # 自动提供 main() 函数
        wg
        logs
        sodium
)
# 或者定义宏传递路径
target_compile_definitions(${PROJECT_NAME} PRIVATE TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/resources")

# === 关键：自动发现并注册所有 TEST() ===
# 网络类用例（组网中继/握手回归/性能）各自绑定固定本机端口，并行执行会互相干扰，统一串行
include(GoogleTest)
gtest_discover_tests(test_main PROPERTIES RUN_SERIAL TRUE)

# 真实 TUN 集成测试工具（默认不参与构建）
add_subdirectory(integration)

