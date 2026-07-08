#include <iostream>
#include <string>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <algorithm>

#pragma comment(lib, "ws2_32.lib")

// Helper function to escape strings for JSON
std::string escape_json(const std::string &s) {
    std::ostringstream o;
    for (auto c = s.cbegin(); c != s.cend(); c++) {
        switch (*c) {
        case '"': o << "\\\""; break;
        case '\\': o << "\\\\"; break;
        case '\b': o << "\\b"; break;
        case '\f': o << "\\f"; break;
        case '\n': o << "\\n"; break;
        case '\r': o << "\\r"; break;
        case '\t': o << "\\t"; break;
        default:
            if ('\x00' <= *c && *c <= '\x1f') {
                o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << (int)*c;
            } else {
                o << *c;
            }
        }
    }
    return o.str();
}

// Helper to read file content into string
std::string read_file_content(const std::string& filepath) {
    std::ifstream in(filepath, std::ios::in | std::ios::binary);
    if (!in) return "";
    std::ostringstream sstr;
    sstr << in.rdbuf();
    return sstr.str();
}

// Runs a command using Windows Job Objects for proper child process cleanup and timeout
bool run_command_in_job(const std::string& cmd_line, DWORD timeout_ms, int& exit_code) {
    HANDLE hJob = CreateJobObjectA(NULL, NULL);
    if (hJob == NULL) return false;
    
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = { 0 };
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(hJob);
        return false;
    }
    
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    
    if (!CreateProcessA(
        NULL,
        const_cast<char*>(cmd_line.c_str()),
        NULL,
        NULL,
        TRUE,
        CREATE_SUSPENDED,
        NULL,
        NULL,
        &si,
        &pi
    )) {
        CloseHandle(hJob);
        return false;
    }
    
    if (!AssignProcessToJobObject(hJob, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CloseHandle(hJob);
        return false;
    }
    
    ResumeThread(pi.hThread);
    
    DWORD wait_res = WaitForSingleObject(pi.hProcess, timeout_ms);
    bool success = true;
    if (wait_res == WAIT_TIMEOUT) {
        TerminateJobObject(hJob, 1);
        success = false;
        exit_code = -1;
    } else {
        DWORD code;
        if (GetExitCodeProcess(pi.hProcess, &code)) {
            exit_code = static_cast<int>(code);
        } else {
            exit_code = -1;
        }
    }
    
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(hJob);
    return success;
}

// Case-insensitive check to find HTTP headers
std::string get_header_value(const std::string& req, const std::string& header_name) {
    std::string req_lower = req;
    std::transform(req_lower.begin(), req_lower.end(), req_lower.begin(), ::tolower);
    std::string name_lower = header_name;
    std::transform(name_lower.begin(), name_lower.end(), name_lower.begin(), ::tolower);
    
    size_t pos = req_lower.find(name_lower);
    if (pos == std::string::npos) return "";
    
    pos += header_name.length();
    // Skip spaces and colon
    while (pos < req.length() && (req[pos] == ' ' || req[pos] == ':')) {
        pos++;
    }
    size_t end_pos = req.find("\r\n", pos);
    if (end_pos == std::string::npos) return req.substr(pos);
    return req.substr(pos, end_pos - pos);
}

// Helper to gracefully close sockets and ensure data gets transmitted
void graceful_close(SOCKET s) {
    shutdown(s, SD_SEND);
    char buf[128];
    while (recv(s, buf, sizeof(buf), 0) > 0) {}
    closesocket(s);
}

void handle_client(SOCKET client_socket) {
    std::vector<char> buffer(8192);
    std::string request;
    
    // Read request headers
    while (true) {
        int res = recv(client_socket, buffer.data(), buffer.size() - 1, 0);
        if (res <= 0) {
            closesocket(client_socket);
            return;
        }
        buffer[res] = '\0';
        request.append(buffer.data(), res);
        
        if (request.find("\r\n\r\n") != std::string::npos) {
            break;
        }
        if (request.length() > 65536) {
            closesocket(client_socket);
            return;
        }
    }
    
    // Parse method and path
    size_t first_line_end = request.find("\r\n");
    if (first_line_end == std::string::npos) return;
    std::string first_line = request.substr(0, first_line_end);
    
    std::string method, path;
    std::istringstream iss(first_line);
    iss >> method >> path;
    
    // Find body start
    size_t header_end_pos = request.find("\r\n\r\n");
    size_t body_start = header_end_pos + 4;
    
    // Parse Content-Length (case-insensitive)
    int content_length = 0;
    std::string cl_str = get_header_value(request, "Content-Length");
    if (!cl_str.empty()) {
        content_length = std::stoi(cl_str);
    }
    
    // Read the rest of the body if not fully received
    std::string body = request.substr(body_start);
    while (body.length() < static_cast<size_t>(content_length)) {
        int needed = content_length - body.length();
        int chunk_size = needed < 8192 ? needed : 8192;
        int res = recv(client_socket, buffer.data(), chunk_size, 0);
        if (res <= 0) break;
        body.append(buffer.data(), res);
    }
    
    std::cout << "\n[Request] " << method << " " << path 
              << " | Content-Length: " << content_length 
              << " | Read Body: " << body.length() << " chars" << std::endl;
              
    // Standard CORS headers
    std::string cors_headers = 
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: POST, GET, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type\r\n";
        
    if (method == "OPTIONS") {
        std::string response = 
            "HTTP/1.1 200 OK\r\n" + cors_headers +
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        send(client_socket, response.c_str(), response.length(), 0);
        graceful_close(client_socket);
        return;
    }
    
    // Serve HTML page directly from the server
    if (method == "GET" && (path == "/" || path == "/index.html" || path == "/compiler.html")) {
        std::cout << "Serving compiler.html frontend..." << std::endl;
        std::string html = read_file_content("compiler.html");
        if (html.empty()) {
            std::string err_msg = "<h1>Error: compiler.html not found in server directory</h1>";
            std::string response = 
                "HTTP/1.1 404 Not Found\r\n" + cors_headers +
                "Content-Type: text/html\r\n" +
                "Content-Length: " + std::to_string(err_msg.length()) + "\r\n" +
                "Connection: close\r\n\r\n" + err_msg;
            send(client_socket, response.c_str(), response.length(), 0);
        } else {
            std::string response = 
                "HTTP/1.1 200 OK\r\n" + cors_headers +
                "Content-Type: text/html\r\n" +
                "Content-Length: " + std::to_string(html.length()) + "\r\n" +
                "Connection: close\r\n\r\n" + html;
            send(client_socket, response.c_str(), response.length(), 0);
        }
        graceful_close(client_socket);
        return;
    }
    
    if (method == "GET" && path == "/health") {
        std::string json = "{\"status\":\"ok\",\"service\":\"Multi-Language Compiler Backend\"}";
        std::string response = 
            "HTTP/1.1 200 OK\r\n" + cors_headers +
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(json.length()) + "\r\n"
            "Connection: close\r\n\r\n" + json;
        send(client_socket, response.c_str(), response.length(), 0);
        graceful_close(client_socket);
        return;
    }
    
    // Check endpoints
    if (method == "POST") {
        bool processed = false;
        bool success = false;
        std::string compile_errors = "";
        std::string run_output = "";
        
        std::string prefix = "temp_" + std::to_string(GetTickCount()) + "_" + std::to_string(rand() % 1000);
        
        if (path == "/compile/cpp") {
            processed = true;
            std::string code_file = prefix + ".cpp";
            std::string exe_file = prefix + ".exe";
            std::string err_file = prefix + "_compile_err.txt";
            std::string out_file = prefix + "_run_out.txt";
            
            std::ofstream out(code_file);
            if (out.is_open()) {
                out << body;
                out.close();
                
                std::cout << "Compiling C++ code..." << std::endl;
                std::string compile_cmd = "cmd.exe /c \"g++ " + code_file + " -o " + exe_file + " > " + err_file + " 2>&1\"";
                int compile_exit = -1;
                bool compile_ok = run_command_in_job(compile_cmd, 15000, compile_exit);
                
                compile_errors = read_file_content(err_file);
                
                if (compile_ok && compile_exit == 0) {
                    std::cout << "C++ Compile success. Running executable..." << std::endl;
                    std::string run_cmd = "cmd.exe /c \"" + exe_file + " > " + out_file + " 2>&1\"";
                    int run_exit = -1;
                    bool run_ok = run_command_in_job(run_cmd, 5000, run_exit);
                    
                    run_output = read_file_content(out_file);
                    if (!run_ok) {
                        run_output += "\n[Error: Program execution timed out (Limit: 5s)]";
                    }
                    success = true;
                } else {
                    std::cout << "C++ Compile failed." << std::endl;
                    if (!compile_ok) {
                        compile_errors += "\n[Error: Compilation timed out (Limit: 15s)]";
                    }
                    success = false;
                }
                
                // Cleanup
                DeleteFileA(code_file.c_str());
                DeleteFileA(exe_file.c_str());
                DeleteFileA(err_file.c_str());
                DeleteFileA(out_file.c_str());
            }
        } 
        else if (path == "/compile/python") {
            processed = true;
            std::string code_file = prefix + ".py";
            std::string out_file = prefix + "_run_out.txt";
            
            std::ofstream out(code_file);
            if (out.is_open()) {
                out << body;
                out.close();
                
                std::cout << "Running Python code..." << std::endl;
                std::string run_cmd = "cmd.exe /c \"python " + code_file + " > " + out_file + " 2>&1\"";
                int run_exit = -1;
                bool run_ok = run_command_in_job(run_cmd, 5000, run_exit);
                
                run_output = read_file_content(out_file);
                if (!run_ok) {
                    run_output += "\n[Error: Program execution timed out (Limit: 5s)]";
                }
                
                success = (run_exit == 0);
                if (!success && !run_ok) {
                    compile_errors = "[Error: Python script timed out]";
                } else if (!success) {
                    compile_errors = run_output;
                    run_output = "";
                }
                
                // Cleanup
                DeleteFileA(code_file.c_str());
                DeleteFileA(out_file.c_str());
            }
        } 
        else if (path == "/compile/java") {
            processed = true;
            std::string temp_dir = "temp_java_" + prefix;
            
            if (CreateDirectoryA(temp_dir.c_str(), NULL)) {
                std::string code_file = temp_dir + "\\Main.java";
                std::string err_file = temp_dir + "\\compile_err.txt";
                std::string out_file = temp_dir + "\\run_out.txt";
                
                std::ofstream out(code_file);
                if (out.is_open()) {
                    out << body;
                    out.close();
                    
                    std::cout << "Compiling Java code..." << std::endl;
                    std::string compile_cmd = "cmd.exe /c \"javac " + code_file + " > " + err_file + " 2>&1\"";
                    int compile_exit = -1;
                    bool compile_ok = run_command_in_job(compile_cmd, 15000, compile_exit);
                    
                    compile_errors = read_file_content(err_file);
                    
                    if (compile_ok && compile_exit == 0) {
                        std::cout << "Java Compile success. Running class..." << std::endl;
                        std::string run_cmd = "cmd.exe /c \"cd " + temp_dir + " && java Main > run_out.txt 2>&1\"";
                        int run_exit = -1;
                        bool run_ok = run_command_in_job(run_cmd, 5000, run_exit);
                        
                        run_output = read_file_content(out_file);
                        if (!run_ok) {
                            run_output += "\n[Error: Program execution timed out (Limit: 5s)]";
                        }
                        success = true;
                    } else {
                        std::cout << "Java Compile failed." << std::endl;
                        if (!compile_ok) {
                            compile_errors += "\n[Error: Compilation timed out (Limit: 15s)]";
                        }
                        success = false;
                    }
                }
                
                // Cleanup Java folder recursively
                std::string cleanup_cmd = "cmd.exe /c \"rmdir /s /q " + temp_dir + "\"";
                system(cleanup_cmd.c_str());
            } else {
                compile_errors = "[Error: Failed to create temporary Java directory]";
                success = false;
            }
        }
        
        if (processed) {
            std::string json_res = "{\n";
            json_res += "  \"success\": " + std::string(success ? "true" : "false") + ",\n";
            json_res += "  \"compile_errors\": \"" + escape_json(compile_errors) + "\",\n";
            json_res += "  \"output\": \"" + escape_json(run_output) + "\"\n";
            json_res += "}";
            
            std::string response = 
                "HTTP/1.1 200 OK\r\n" + cors_headers +
                "Content-Type: application/json\r\n" +
                "Content-Length: " + std::to_string(json_res.length()) + "\r\n" +
                "Connection: close\r\n\r\n" + json_res;
            send(client_socket, response.c_str(), response.length(), 0);
            graceful_close(client_socket);
            std::cout << "Finished processing request." << std::endl;
            return;
        }
    }
    
    // Default 404
    std::string html = "<h1>404 Not Found</h1>";
    std::string response = 
        "HTTP/1.1 404 Not Found\r\n" + cors_headers +
        "Content-Type: text/html\r\n"
        "Content-Length: " + std::to_string(html.length()) + "\r\n"
        "Connection: close\r\n\r\n" + html;
    send(client_socket, response.c_str(), response.length(), 0);
    graceful_close(client_socket);
}

int main() {
    srand(static_cast<unsigned int>(GetTickCount()));
    
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "WSAStartup failed." << std::endl;
        return 1;
    }
    
    SOCKET server_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (server_socket == INVALID_SOCKET) {
        std::cerr << "Socket creation failed." << std::endl;
        WSACleanup();
        return 1;
    }
    
    char optval = 1;
    setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));
    
    sockaddr_in server_addr;
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(8080);
    
    if (bind(server_socket, (sockaddr*)&server_addr, sizeof(server_addr)) == SOCKET_ERROR) {
        std::cerr << "Bind failed with error: " << WSAGetLastError() << std::endl;
        closesocket(server_socket);
        WSACleanup();
        return 1;
    }
    
    if (listen(server_socket, SOMAXCONN) == SOCKET_ERROR) {
        std::cerr << "Listen failed." << std::endl;
        closesocket(server_socket);
        WSACleanup();
        return 1;
    }
    
    std::cout << "Starting Multi-Language Compiler Server on http://localhost:8080..." << std::endl;
    
    while (true) {
        SOCKET client_socket = accept(server_socket, NULL, NULL);
        if (client_socket == INVALID_SOCKET) {
            std::cerr << "Accept failed." << std::endl;
            continue;
        }
        handle_client(client_socket);
    }
    
    closesocket(server_socket);
    WSACleanup();
    return 0;
}
