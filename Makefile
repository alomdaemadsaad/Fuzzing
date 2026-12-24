target: target.c
	$(CC) -g -O0 -fsanitize=address,undefined -o target target.c

fuzz: target
	python3 fuzzer.py ./target

clean:
	rm -rf target crashes
