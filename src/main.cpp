#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <iostream>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <openssl/evp.h>
#include <vector>
#include <zlib.h>

std::string to_hex(const unsigned char* data, size_t len) {
    std::ostringstream ss;
    for (size_t i = 0; i < len; i++)
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
    return ss.str();
}

size_t get_file_size(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) throw std::runtime_error("cannot open file");
    return static_cast<size_t>(in.tellg());
}

std::string git_hash_object_write(const std::string& filepath) {
    const size_t CHUNK = 16384;

    // --- Step 1: file setup ---
    size_t file_size = get_file_size(filepath);
    std::ifstream in(filepath, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open file: " + filepath);

    // --- Step 2: initialize hash and zlib ---
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha1(), nullptr);

    z_stream strm{};
    if (deflateInit(&strm, Z_BEST_COMPRESSION) != Z_OK)
        throw std::runtime_error("deflateInit failed");

    // --- Step 3: compute header ---
    std::string header = "blob " + std::to_string(file_size) + '\0';

    // Hash header
    EVP_DigestUpdate(mdctx, header.data(), header.size());

    // We'll fill real hash later
    // For now, use a temporary path (we’ll rename once we have hash)
    std::filesystem::create_directories(".git/objects/tmp");
    std::ofstream out(".git/objects/tmp/blobtmp", std::ios::binary);
    if (!out) throw std::runtime_error("cannot open temp object file");

    // --- Step 4: feed header into compressor ---
    std::vector<unsigned char> outbuf(CHUNK);
    strm.next_in = (Bytef*)header.data();
    strm.avail_in = header.size();
    do {
        strm.avail_out = CHUNK;
        strm.next_out = outbuf.data();
        deflate(&strm, Z_NO_FLUSH);
        size_t have = CHUNK - strm.avail_out;
        out.write(reinterpret_cast<char*>(outbuf.data()), have);
    } while (strm.avail_out == 0);

    // --- Step 5: stream file chunks ---
    std::vector<char> inbuf(CHUNK);
    while (true) {
        in.read(inbuf.data(), CHUNK);
        std::streamsize bytes_read = in.gcount();
        if (bytes_read <= 0) break;

        // Hash
        EVP_DigestUpdate(mdctx, inbuf.data(), bytes_read);

        // Compress
        strm.next_in = reinterpret_cast<Bytef*>(inbuf.data());
        strm.avail_in = bytes_read;

        int flush = in.eof() ? Z_FINISH : Z_NO_FLUSH;
        do {
            strm.avail_out = CHUNK;
            strm.next_out = outbuf.data();
            deflate(&strm, flush);
            size_t have = CHUNK - strm.avail_out;
            out.write(reinterpret_cast<char*>(outbuf.data()), have);
        } while (strm.avail_out == 0);

        if (in.eof()) break;
    }

    deflateEnd(&strm);
    out.close();

    // --- Step 6: finalize SHA1 hash ---
    unsigned char hash_bytes[EVP_MAX_MD_SIZE];
    unsigned int hash_len;
    EVP_DigestFinal_ex(mdctx, hash_bytes, &hash_len);
    EVP_MD_CTX_free(mdctx);

    std::string hash = to_hex(hash_bytes, hash_len);

    // --- Step 7: move temp file to .git/objects/<xx>/<rest> ---
    std::string dir = hash.substr(0, 2);
    std::string filename = hash.substr(2);
    std::filesystem::path final_dir = std::filesystem::path(".git") / "objects" / dir;
    std::filesystem::create_directories(final_dir);
    std::filesystem::path final_path = final_dir / filename;
    std::filesystem::rename(".git/objects/tmp/blobtmp", final_path);

    return hash;
}

std::string git_cat_file(const std::string& hash) {
    std::string dir = hash.substr(0, 2);
    std::string filename = hash.substr(2);
    std::filesystem::path object_path = std::filesystem::path(".git") / "objects" / dir / filename;

    if (!std::filesystem::exists(object_path)) {
        throw std::runtime_error("object not found: " + hash);
    }

    // Read compressed contents
    std::ifstream file(object_path, std::ios::binary);
    if (!file) throw std::runtime_error("cannot open object file");

    std::vector<unsigned char> compressed((std::istreambuf_iterator<char>(file)),
                                          std::istreambuf_iterator<char>());
    file.close();

    // Setup zlib decompression
    z_stream strm{};
    strm.next_in = compressed.data();
    strm.avail_in = compressed.size();

    if (inflateInit(&strm) != Z_OK)
        throw std::runtime_error("inflateInit failed");

    std::vector<unsigned char> outbuf(32768);
    std::string decompressed;

    int ret;
    do {
        strm.next_out = outbuf.data();
        strm.avail_out = outbuf.size();
        ret = inflate(&strm, Z_NO_FLUSH);

        if (ret == Z_STREAM_ERROR || ret == Z_DATA_ERROR || ret == Z_MEM_ERROR)
            throw std::runtime_error("inflate error");

        size_t have = outbuf.size() - strm.avail_out;
        decompressed.append(reinterpret_cast<char*>(outbuf.data()), have);
    } while (ret != Z_STREAM_END);

    inflateEnd(&strm);

    // Find the header separator '\0'
    size_t header_end = decompressed.find('\0');
    if (header_end == std::string::npos)
        throw std::runtime_error("invalid blob format");

    // Extract content (after null byte)
    std::string content = decompressed.substr(header_end + 1);
    return content;
}

std::array<unsigned char, 20> hex_to_raw20(const std::string& hex) {
    std::array<unsigned char, 20> out{};
    for (int i = 0; i < 20; i++) {
        unsigned int byte;
        sscanf(hex.substr(i * 2, 2).c_str(), "%02x", &byte);
        out[i] = static_cast<unsigned char>(byte);
    }
    return out;
}

struct TreeEntry {
    std::string mode;       // e.g., "100644"
    std::string name;       // e.g., "main.cpp"
    std::array<unsigned char,20> sha; // raw 20-byte
};
std::string git_write_tree(const std::string& directory);

std::vector<TreeEntry> build_tree_entries(const std::string& path) {
    std::vector<TreeEntry> entries;

    for (auto& entry : std::filesystem::directory_iterator(path)) {
        if (entry.path().filename() == ".git") continue;

        if (entry.is_directory()) {
            // Recursively write nested tree
            std::string subtree_hash = git_write_tree(entry.path().string());
            TreeEntry te;
            te.mode = "40000";
            te.name = entry.path().filename().string();
            te.sha = hex_to_raw20(subtree_hash);
            entries.push_back(te);
        } 
        else if (entry.is_regular_file()) {
            std::string blob_hash = git_hash_object_write(entry.path().string());
            TreeEntry te;
            te.mode = "100644";
            te.name = entry.path().filename().string();
            te.sha = hex_to_raw20(blob_hash);
            entries.push_back(te);
        }
    }

    // Git requires lexicographic sort
    std::sort(entries.begin(), entries.end(),
              [](auto& a, auto& b) { return a.name < b.name; });

    return entries;
}

std::string git_write_tree(const std::string& directory = ".") {
    const size_t CHUNK = 16384;

    // 1. Collect tree entries
    auto entries = build_tree_entries(directory);

    // Compute total payload size
    size_t body_size = 0;
    for (auto& e : entries) {
        body_size += e.mode.size() + 1;            // mode + space
        body_size += e.name.size() + 1;            // name + null
        body_size += 20;                           // raw sha
    }

    // ----- 2. SHA1 setup -----
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha1(), nullptr);

    // ----- 3. Zlib setup -----
    z_stream strm{};
    if (deflateInit(&strm, Z_BEST_COMPRESSION) != Z_OK)
        throw std::runtime_error("deflateInit failed");

    // Create temp output
    std::filesystem::create_directories(".git/objects/tmp");
    std::ofstream out(".git/objects/tmp/tree_tmp", std::ios::binary);

    // ----- 4. Write header -----
    std::string header = "tree " + std::to_string(body_size) + '\0';

    EVP_DigestUpdate(mdctx, header.data(), header.size());

    // zlib header
    {
        std::vector<unsigned char> buf(CHUNK);
        strm.next_in = (Bytef*)header.data();
        strm.avail_in = header.size();

        do {
            strm.avail_out = CHUNK;
            strm.next_out = buf.data();
            deflate(&strm, Z_NO_FLUSH);
            size_t have = CHUNK - strm.avail_out;
            out.write((char*)buf.data(), have);
        } while (strm.avail_out == 0);
    }

    // ----- 5. Write each entry progressively -----
    std::vector<unsigned char> buf(CHUNK);

    for (auto& e : entries) {
        // mode + space
        std::string m = e.mode + " ";
        EVP_DigestUpdate(mdctx, m.data(), m.size());
        strm.next_in = (Bytef*)m.data();
        strm.avail_in = m.size();
        do {
            strm.avail_out = CHUNK;
            strm.next_out = buf.data();
            deflate(&strm, Z_NO_FLUSH);
            size_t have = CHUNK - strm.avail_out;
            out.write((char*)buf.data(), have);
        } while (strm.avail_out == 0);

        // name + null
        std::string nm = e.name;
        EVP_DigestUpdate(mdctx, nm.data(), nm.size());
        strm.next_in = (Bytef*)nm.data();
        strm.avail_in = nm.size();
        do {
            strm.avail_out = CHUNK;
            strm.next_out = buf.data();
            deflate(&strm, Z_NO_FLUSH);
            size_t have = CHUNK - strm.avail_out;
            out.write((char*)buf.data(), have);
        } while (strm.avail_out == 0);

        // null byte
        char zero = '\0';
        EVP_DigestUpdate(mdctx, &zero, 1);
        strm.next_in = (Bytef*)&zero;
        strm.avail_in = 1;
        do {
            strm.avail_out = CHUNK;
            strm.next_out = buf.data();
            deflate(&strm, Z_NO_FLUSH);
            size_t have = CHUNK - strm.avail_out;
            out.write((char*)buf.data(), have);
        } while (strm.avail_out == 0);

        // SHA raw (20 bytes)
        EVP_DigestUpdate(mdctx, e.sha.data(), 20);
        strm.next_in = (Bytef*)e.sha.data();
        strm.avail_in = 20;
        do {
            strm.avail_out = CHUNK;
            strm.next_out = buf.data();
            deflate(&strm, Z_NO_FLUSH);
            size_t have = CHUNK - strm.avail_out;
            out.write((char*)buf.data(), have);
        } while (strm.avail_out == 0);
    }

    // ---- FINISH compression ----
    int flush = Z_FINISH;
    do {
        strm.avail_out = CHUNK;
        strm.next_out = buf.data();
        deflate(&strm, flush);
        size_t have = CHUNK - strm.avail_out;
        out.write((char*)buf.data(), have);
    } while (strm.avail_out == 0);

    deflateEnd(&strm);
    out.close();

    // ----- 6. Finalize SHA1 -----
    unsigned char hash_bytes[20];
    unsigned int hash_len;
    EVP_DigestFinal_ex(mdctx, hash_bytes, &hash_len);
    EVP_MD_CTX_free(mdctx);

    // to hex
    std::string hash;
    char tmp[3];
    for (int i = 0; i < 20; i++) {
        sprintf(tmp, "%02x", hash_bytes[i]);
        hash += tmp;
    }

    // ----- 7. Move to .git/objects/<xx>/<rest> -----
    std::string dir = hash.substr(0, 2);
    std::string file = hash.substr(2);

    std::filesystem::create_directories(".git/objects/" + dir);
    std::filesystem::rename(".git/objects/tmp/tree_tmp",
                            ".git/objects/" + dir + "/" + file);

    return hash;
}

void git_ls_tree(const std::string& hash, const bool name_only) {
    std::string dir = hash.substr(0, 2);
    std::string filename = hash.substr(2);
    std::filesystem::path object_path = std::filesystem::path(".git") / "objects" / dir / filename;

    if (!std::filesystem::exists(object_path)) {
        throw std::runtime_error("object not found: " + hash);
    }

    std::ifstream file(object_path, std::ios::binary);
    if (!file) throw std::runtime_error("cannot open object file");

    std::vector<unsigned char> compressed((std::istreambuf_iterator<char>(file)),
                                          std::istreambuf_iterator<char>());
    file.close();

    z_stream strm{};
    strm.next_in = compressed.data();
    strm.avail_in = compressed.size();

    if (inflateInit(&strm) != Z_OK)
        throw std::runtime_error("inflateInit failed");

    std::vector<unsigned char> outbuf(32768);
    std::string decompressed;

    int ret;
    do {
        strm.next_out = outbuf.data();
        strm.avail_out = outbuf.size();
        ret = inflate(&strm, Z_NO_FLUSH);

        if (ret == Z_STREAM_ERROR || ret == Z_DATA_ERROR || ret == Z_MEM_ERROR)
            throw std::runtime_error("inflate error");

        size_t have = outbuf.size() - strm.avail_out;
        decompressed.append(reinterpret_cast<char*>(outbuf.data()), have);
    } while (ret != Z_STREAM_END);

    inflateEnd(&strm);

    // Find the header separator '\0'
    size_t header_end = decompressed.find('\0');
    if (header_end == std::string::npos)
        throw std::runtime_error("invalid blob format");

    // Extract content (after null byte)
    std::string content = decompressed.substr(header_end + 1);

    size_t i = 0;
    while (i < content.size()) {
        // ---- 1. Parse mode (ASCII until space)
        std::string mode;
        while (i < content.size() && content[i] != ' ') {
            mode.push_back(content[i]);
            i++;
        }
        if (i >= content.size()) break;
        i++; // skip ' '

        // ---- 2. Parse name (ASCII until null byte)
        std::string name;
        while (i < content.size() && content[i] != '\0') {
            name.push_back(content[i]);
            i++;
        }
        if (i >= content.size()) break;
        i++; // skip null byte

        // ---- 3. Parse 20-byte SHA
        if (i + 20 > content.size()) 
            throw std::runtime_error("invalid tree entry (sha truncated)");

        unsigned char sha_raw[20];
        std::memcpy(sha_raw, &content[i], 20);
        i += 20;

        // Convert SHA to hex for printing
        std::string sha_hex;
        sha_hex.reserve(40);
        const char* hex = "0123456789abcdef";
        for (int b = 0; b < 20; b++) {
            sha_hex.push_back(hex[(sha_raw[b] >> 4) & 0xF]);
            sha_hex.push_back(hex[(sha_raw[b] & 0xF)]);
        }

        // ---- 4. Output
        if (name_only) {
            std::cout << name << "\n";
        } else {
            std::cout << mode << " " << sha_hex << " " << name << "\n";
        }

    }
}

std::string git_commit_tree(const std::string& tree_hash, const std::string& parent_hash, const std::string& msg) {
    const size_t CHUNK = 16384;

    // -------------------------
    // 1. Build commit body in parts, measure body size
    // -------------------------

    std::string name = "User";
    std::string email = "user@example.com";

    time_t now = time(nullptr);
    long tz = 19800;  // +0530
    char tb[64];
    sprintf(tb, "%ld %+05ld", now, tz / 36);
    std::string timestamp(tb);

    std::vector<std::string> lines;

    lines.push_back("tree "   + tree_hash + "\n");

    if (!parent_hash.empty())
        lines.push_back("parent " + parent_hash + "\n");

    lines.push_back("author "    + name + " <" + email + "> " + timestamp + "\n");
    lines.push_back("committer " + name + " <" + email + "> " + timestamp + "\n");
    lines.push_back("\n");
    lines.push_back(msg + "\n");

    size_t body_size = 0;
    for (auto& s : lines)
        body_size += s.size();

    // -------------------------
    // 2. Initialize SHA1 (for header + body)
    // -------------------------
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha1(), nullptr);

    // -------------------------
    // 3. Initialize zlib (progressive)
    // -------------------------
    z_stream strm{};
    if (deflateInit(&strm, Z_BEST_COMPRESSION) != Z_OK)
        throw std::runtime_error("deflateInit failed");

    std::filesystem::create_directories(".git/objects/tmp");
    std::ofstream out(".git/objects/tmp/commit_tmp", std::ios::binary);

    std::vector<unsigned char> buf(CHUNK);

    // -------------------------
    // 4. Write header progressively
    // -------------------------

    std::string header = "commit " + std::to_string(body_size) + '\0';

    // SHA1 header
    EVP_DigestUpdate(mdctx, header.data(), header.size());

    // zlib header
    strm.next_in = (Bytef*)header.data();
    strm.avail_in = header.size();
    do {
        strm.avail_out = CHUNK;
        strm.next_out = buf.data();
        deflate(&strm, Z_NO_FLUSH);
        size_t have = CHUNK - strm.avail_out;
        out.write((char*)buf.data(), have);
    } while (strm.avail_out == 0);

    // -------------------------
    // 5. Write body lines progressively
    // -------------------------
    for (auto& s : lines) {
        EVP_DigestUpdate(mdctx, s.data(), s.size());

        strm.next_in = (Bytef*)s.data();
        strm.avail_in = s.size();

        do {
            strm.avail_out = CHUNK;
            strm.next_out = buf.data();
            deflate(&strm, Z_NO_FLUSH);
            size_t have = CHUNK - strm.avail_out;
            out.write((char*)buf.data(), have);
        } while (strm.avail_out == 0);
    }

    // -------------------------
    // 6. Finish zlib compression
    // -------------------------
    int flush = Z_FINISH;
    do {
        strm.avail_out = CHUNK;
        strm.next_out = buf.data();
        deflate(&strm, flush);
        size_t have = CHUNK - strm.avail_out;
        out.write((char*)buf.data(), have);
    } while (strm.avail_out == 0);

    deflateEnd(&strm);
    out.close();

    // -------------------------
    // 7. Finalize SHA1
    // -------------------------
    unsigned char hash_raw[20];
    unsigned int hash_len;

    EVP_DigestFinal_ex(mdctx, hash_raw, &hash_len);
    EVP_MD_CTX_free(mdctx);

    // Convert SHA to hex
    std::string hash;
    char tmp[3];
    for (int i = 0; i < 20; i++) {
        sprintf(tmp, "%02x", hash_raw[i]);
        hash += tmp;
    }

    // -------------------------
    // 8. Move compressed object into final place
    // -------------------------
    std::string dir = hash.substr(0, 2);
    std::string file = hash.substr(2);

    std::filesystem::create_directories(".git/objects/" + dir);
    std::filesystem::rename(".git/objects/tmp/commit_tmp",
                            ".git/objects/" + dir + "/" + file);

    return hash;
}

int main(int argc, char *argv[])
{
    // Flush after every std::cout / std::cerr
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;

    // You can use print statements as follows for debugging, they'll be visible when running tests.
    std::cerr << "Logs from your program will appear here!\n";

    // TODO: Uncomment the code below to pass the first stage
    //
    if (argc < 2) {
        std::cerr << "No command provided.\n";
        return EXIT_FAILURE;
    }
    
    std::string command = argv[1];
    
    if (command == "init") {
        try {
            std::filesystem::create_directory(".git");
            std::filesystem::create_directory(".git/objects");
            std::filesystem::create_directory(".git/refs");
    
            std::ofstream headFile(".git/HEAD");
            if (headFile.is_open()) {
                headFile << "ref: refs/heads/main\n";
                headFile.close();
            } else {
                std::cerr << "Failed to create .git/HEAD file.\n";
                return EXIT_FAILURE;
            }
    
            std::cout << "Initialized git directory\n";
        } catch (const std::filesystem::filesystem_error& e) {
            std::cerr << e.what() << '\n';
            return EXIT_FAILURE;
        }
    } else if (command == "hash-object"){
        try{
            std::string flag = argv[2];
            if (flag == "-w") {
                std::string filename = argv[3];
                std::string file_hash = git_hash_object_write(filename);
                std::cout<<file_hash<<std::endl;
            } else {
                std::cerr<<"unknown params"<<std::endl;
            }
        }catch(std::exception &e) {
            std::cerr<<"Error in hash-object"<<std::endl;
        }
    } else if (command == "cat-file") {
        try{
            std::string flag = argv[2];
            if (flag == "-p") {
                std::string hash = argv[3];
                std::string content = git_cat_file(hash);
                std::cout<<content;
            } else {
                std::cerr<<"unknown params"<<std::endl;
            }
        }catch(std::exception &e) {
            std::cerr<<"Error in cat-file"<<std::endl;
        }
    } else if (command == "ls-tree") {
        bool name_only = false;
        for(int i=2; i<argc; i++) {
            if (std::string(argv[i]) == "--name-only") {
                name_only = true;
            }
        }
        std::string hash = argv[argc-1];
        git_ls_tree(hash, name_only);
    } else if (command == "write-tree") {
        std::string hash = git_write_tree();
        std::cout<<hash<<std::endl;
    } else if (command == "commit-tree") {
        std::string tree_hash = argv[2], parent_hash, msg;
        for (int i=3; i<argc; i++) {
            if (std::string(argv[i]) == "-p") {
                parent_hash = std::string(argv[++i]);
            } else if (std::string(argv[i]) == "-m") {
                msg = std::string(argv[++i]);
            }
        }

        std::string hash = git_commit_tree(tree_hash, parent_hash, msg);
        std::cout<<hash<<std::endl;
    }
    else {
        std::cerr << "Unknown command " << command << '\n';
        return EXIT_FAILURE;
    }
    
    return EXIT_SUCCESS;
}
