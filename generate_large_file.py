# Simple script to generate a large text file
def generate_large_file(filename, size_in_mb):
    # Calculate approximate bytes (1 MB = 1,048,576 bytes)
    target_size = size_in_mb * 1024 * 1024
    line = "This is test data for hashing. Repeat to make the file large. Current date: September 22, 2025.\n"
    with open(filename, 'w') as f:
        bytes_written = 0
        while bytes_written < target_size:
            f.write(line)
            bytes_written += len(line)

# Example: Create a 1MB file named 'large_test.txt'
generate_large_file('test_file.txt', 1)  # Change 1 to 5 for 5MB, etc.
print("File created!")