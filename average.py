with open("connection_time.txt") as file:
    numbers = [int(line.rstrip()) for line in file]

print(f"Average: {sum(numbers) / len(numbers)}")
