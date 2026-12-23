package clientconfig

func stripJSONC(input []byte) []byte {
	output := make([]byte, 0, len(input))
	inString, escaped := false, false
	for i := 0; i < len(input); {
		c := input[i]
		if inString {
			output = append(output, c)
			i++
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			output = append(output, c)
			i++
			continue
		}
		if c == '/' && i+1 < len(input) && input[i+1] == '/' {
			output = append(output, ' ', ' ')
			i += 2
			for i < len(input) && input[i] != '\n' {
				output = append(output, ' ')
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(input) && input[i+1] == '*' {
			output = append(output, ' ', ' ')
			i += 2
			for i < len(input) {
				if input[i] == '*' && i+1 < len(input) && input[i+1] == '/' {
					output = append(output, ' ', ' ')
					i += 2
					break
				}
				if input[i] == '\n' || input[i] == '\r' {
					output = append(output, input[i])
				} else {
					output = append(output, ' ')
				}
				i++
			}
			continue
		}
		output = append(output, c)
		i++
	}

	inString, escaped = false, false
	for i := 0; i < len(output); i++ {
		if inString {
			if escaped {
				escaped = false
			} else if output[i] == '\\' {
				escaped = true
			} else if output[i] == '"' {
				inString = false
			}
			continue
		}
		if output[i] == '"' {
			inString = true
			continue
		}
		if output[i] != ',' {
			continue
		}
		j := i + 1
		for j < len(output) && (output[j] == ' ' || output[j] == '\t' || output[j] == '\r' || output[j] == '\n') {
			j++
		}
		if j < len(output) && (output[j] == '}' || output[j] == ']') {
			output[i] = ' '
		}
	}
	return output
}
