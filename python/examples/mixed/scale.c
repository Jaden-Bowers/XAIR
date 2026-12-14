int scale(int number) {
    return number * 3;
}

int first_letter(int count, char **words) {
    if (count < 2) return 0;
    return words[1][0];
}
