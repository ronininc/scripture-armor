my $c = $ARGV[0];
system("sh -c $c");
eval $c;
