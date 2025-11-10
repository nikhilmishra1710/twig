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

    // Create .git/objects/<dir>/<filename>
    unsigned char dummy_hash[EVP_MAX_MD_SIZE];
    unsigned int dummy_len;
    EVP_DigestFinal_ex(mdctx, dummy_hash, &dummy_len); // for temp init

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
                std::cout<<content<<std::endl;
            } else {
                std::cerr<<"unknown params"<<std::endl;
            }
        }catch(std::exception &e) {
            std::cerr<<"Error in cat-file"<<std::endl;
        }
    } else {
        std::cerr << "Unknown command " << command << '\n';
        return EXIT_FAILURE;
    }
    
    return EXIT_SUCCESS;
}
