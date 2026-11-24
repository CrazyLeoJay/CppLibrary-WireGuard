# 真实 TUN 集成测试工具 wg_node：默认不参与构建（运行需要 /dev/net/tun 与特权环境），按需编译：
#   cmake --build build-docker --target wg_node
# 运行方式见同目录 run-mesh-integration.sh
cmake_minimum_required(VERSION 3.22.1)
project(wg_integration)

add_executable(wg_node EXCLUDE_FROM_ALL wg_node.cpp)
target_link_libraries(wg_node PRIVATE wg logs sodium)
